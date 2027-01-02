/*
 * Lets search find locked pages once the password has been entered.
 *
 * The build keeps locked pages out of search/search_index.json and puts them,
 * encrypted with the docs key, in search/encrypted_search_index.json. When the
 * theme downloads the index, this adds the locked entries it can decrypt with
 * the keys the password lock saved in this tab. They're kept in localStorage
 * too, so a new tab starts with them.
 *
 * Runs before the theme, so it can step in when the theme asks for the index.
 *
 * Public pages also carry their full menu and tabs, and any unlocked-only parts
 * of the page, encrypted, in data-locked ("key id;iv;ciphertext"). Once the
 * password has been entered in this tab, this swaps them in.
 */
(function () {
  "use strict";

  var INDEX = /\/search\/search_index\.json(?:[?#]|$)/;
  var tried = null; // key id -> key used when the index was built

  function savedKeys(storage) {
    storage = storage || sessionStorage;
    var keys = {};
    for (var i = 0; i < storage.length; i++) {
      var id = storage.key(i);
      var value = storage.getItem(id);
      if (id.indexOf("encryptcontent_") === 0 && /^[0-9a-f]{64}$/i.test(value || "")) keys[id] = value;
    }
    return keys;
  }

  // A new tab starts with the keys from the last unlock. After a new build they're out of date: the lock
  // then uses the password it remembers, and saves the new ones.
  function shareKeys(from, to) {
    var keys = savedKeys(from);
    for (var id in keys) to.setItem(id, keys[id]);
  }
  if (Object.keys(savedKeys()).length === 0) shareKeys(localStorage, sessionStorage);

  function bytes(base64) {
    return Uint8Array.from(atob(base64), function (c) { return c.charCodeAt(0); });
  }

  async function decryptText(hexKey, bundle) {
    var parts = bundle.split(";");
    var raw = new Uint8Array(hexKey.match(/../g).map(function (h) { return parseInt(h, 16); }));
    var key = await crypto.subtle.importKey("raw", raw, "AES-CBC", false, ["decrypt"]);
    var plain = await crypto.subtle.decrypt({ name: "AES-CBC", iv: bytes(parts[0]) }, key, bytes(parts[1]));
    return new TextDecoder().decode(plain);
  }

  async function decrypt(hexKey, bundle) {
    return JSON.parse(await decryptText(hexKey, bundle));
  }

  // Public pages: swap in the full menu and tabs if this tab has the key.
  function unlockMenus() {
    if (!window.crypto || !crypto.subtle) return;
    var keys = savedKeys();
    document.querySelectorAll("[data-locked]").forEach(function (menu) {
      var parts = menu.getAttribute("data-locked").split(";");
      if (parts.length !== 3 || !keys[parts[0]]) return;
      decryptText(keys[parts[0]], parts[1] + ";" + parts[2]).then(function (html) {
        menu.innerHTML = html;
        menu.removeAttribute("data-locked");
      }, function () {
        // Old or wrong key: keep the public menu.
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    // With instant loading the theme swaps pages without a reload; document$ fires for each.
    if (window.document$ && typeof document$.subscribe === "function") document$.subscribe(unlockMenus);
    else unlockMenus();
  });

  async function buildIndex(url) {
    var keys = savedKeys();
    tried = keys;
    var index = await fetch(url).then(function (r) {
      if (!r.ok) throw new Error(r.statusText);
      return r.json();
    });
    var locked = await fetch(url.replace("search_index.json", "encrypted_search_index.json"))
      .then(function (r) { return r.ok ? r.json() : {}; })
      .catch(function () { return {}; });
    for (var id in locked) {
      if (!keys[id]) continue;
      try {
        index.docs = index.docs.concat(await decrypt(keys[id], locked[id]));
      } catch (e) {
        // Old or wrong key: leave those pages out.
      }
    }
    return index;
  }

  var open = XMLHttpRequest.prototype.open;
  var send = XMLHttpRequest.prototype.send;

  XMLHttpRequest.prototype.open = function (method, url) {
    this._indexUrl = method === "GET" && INDEX.test(String(url)) ? new URL(String(url), location.href).href : null;
    return open.apply(this, arguments);
  };

  XMLHttpRequest.prototype.send = function () {
    var xhr = this;
    if (!xhr._indexUrl || !window.crypto || !crypto.subtle || Object.keys(savedKeys()).length === 0) {
      if (xhr._indexUrl) tried = savedKeys();
      return send.apply(xhr, arguments);
    }
    buildIndex(xhr._indexUrl).then(function (index) {
      Object.defineProperty(xhr, "status", { value: 200 });
      Object.defineProperty(xhr, "response", { value: new Blob([JSON.stringify(index)], { type: "application/json" }) });
      xhr.dispatchEvent(new Event("load"));
    }, function () {
      Object.defineProperty(xhr, "status", { value: 0 });
      xhr.dispatchEvent(new Event("error"));
    });
  };

  // The theme loads the index once per tab, so reload after a new unlock to load it again.
  window.addEventListener("encryptcontent_event", function () {
    shareKeys(sessionStorage, localStorage);
    if (tried === null) return;
    var keys = savedKeys();
    for (var id in keys) {
      if (tried[id] !== keys[id]) {
        location.reload();
        return;
      }
    }
  });
})();
