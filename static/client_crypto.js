/**
 * Browser-only encryption for Secure Transfer (AES-GCM + PBKDF2).
 * Format: "SFT1" + 16-byte salt + 12-byte IV + ciphertext (includes GCM tag).
 */
(function (global) {
  var MAGIC_STR = "SFT1";
  var PBKDF2_ITERS = 310000;

  function magicBytes() {
    return new TextEncoder().encode(MAGIC_STR);
  }

  function deriveKey(password, salt) {
    var enc = new TextEncoder();
    return crypto.subtle
      .importKey("raw", enc.encode(password), "PBKDF2", false, [
        "deriveBits",
        "deriveKey",
      ])
      .then(function (keyMaterial) {
        return crypto.subtle.deriveKey(
          {
            name: "PBKDF2",
            salt: salt,
            iterations: PBKDF2_ITERS,
            hash: "SHA-256",
          },
          keyMaterial,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"]
        );
      });
  }

  global.SFTClient = {
    PBKDF2_ITERS: PBKDF2_ITERS,

    encrypt: function (plainBuffer, password) {
      var salt = crypto.getRandomValues(new Uint8Array(16));
      var iv = crypto.getRandomValues(new Uint8Array(12));
      return deriveKey(password, salt).then(function (key) {
        return crypto.subtle.encrypt(
          { name: "AES-GCM", iv: iv },
          key,
          plainBuffer
        );
      }).then(function (ct) {
        var m = magicBytes();
        var ctu = new Uint8Array(ct);
        var out = new Uint8Array(m.length + salt.length + iv.length + ctu.length);
        out.set(m, 0);
        out.set(salt, m.length);
        out.set(iv, m.length + salt.length);
        out.set(ctu, m.length + salt.length + iv.length);
        return out.buffer;
      });
    },

    decrypt: function (buffer, password) {
      var u = new Uint8Array(buffer);
      var m = magicBytes();
      if (u.length < m.length + 16 + 12) {
        return Promise.reject(new Error("File is too small or not browser-encrypted."));
      }
      for (var i = 0; i < m.length; i++) {
        if (u[i] !== m[i]) {
          return Promise.reject(new Error("Not a browser-encrypted file (bad header)."));
        }
      }
      var salt = u.subarray(m.length, m.length + 16);
      var iv = u.subarray(m.length + 16, m.length + 16 + 12);
      var ct = u.subarray(m.length + 16 + 12);
      return deriveKey(password, salt).then(function (key) {
        return crypto.subtle.decrypt(
          { name: "AES-GCM", iv: iv },
          key,
          ct
        );
      });
    },
  };
})(typeof window !== "undefined" ? window : globalThis);
