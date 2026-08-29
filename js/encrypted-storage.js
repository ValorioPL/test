(function () {
  const SECRET_KEY = 'mobywatel-local-storage-v1';
  const ENCODED_PREFIX = 'enc_';

  function encodeString(value) {
    return String(value == null ? '' : value);
  }

  function toBytes(value) {
    return new TextEncoder().encode(encodeString(value));
  }

  function xorBytes(buffer, keyBytes) {
    const output = new Uint8Array(buffer.length);
    for (let i = 0; i < buffer.length; i += 1) {
      output[i] = buffer[i] ^ keyBytes[i % keyBytes.length] ^ 0x5a;
    }
    return output;
  }

  function base64Encode(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function base64Decode(str) {
    const binary = atob(String(str));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function encryptValue(value) {
    const keyBytes = toBytes(SECRET_KEY);
    const dataBytes = toBytes(value);
    return base64Encode(xorBytes(dataBytes, keyBytes));
  }

  function decryptValue(value) {
    try {
      const keyBytes = toBytes(SECRET_KEY);
      const transformed = xorBytes(base64Decode(value), keyBytes);
      return new TextDecoder().decode(transformed);
    } catch (_) {
      return null;
    }
  }

  function isProtectedKey(key) {
    return typeof key === 'string' && !key.startsWith(ENCODED_PREFIX);
  }

  const nativeSetItem = Storage.prototype.setItem;
  const nativeGetItem = Storage.prototype.getItem;
  const nativeRemoveItem = Storage.prototype.removeItem;

  Storage.prototype.setItem = function (key, value) {
    if (isProtectedKey(String(key))) {
      return nativeSetItem.call(this, ENCODED_PREFIX + String(key), encryptValue(value));
    }
    return nativeSetItem.call(this, key, value);
  };

  Storage.prototype.getItem = function (key) {
    const rawKey = String(key);
    const encodedValue = nativeGetItem.call(this, ENCODED_PREFIX + rawKey);
    if (encodedValue !== null) {
      const decoded = decryptValue(encodedValue);
      if (decoded !== null) {
        return decoded;
      }
    }
    return nativeGetItem.call(this, rawKey);
  };

  Storage.prototype.removeItem = function (key) {
    const rawKey = String(key);
    nativeRemoveItem.call(this, ENCODED_PREFIX + rawKey);
    return nativeRemoveItem.call(this, rawKey);
  };

  window.mobywatelProfile = {
    setCurrentProfile: function (profileId, profileKey) {
      if (!profileId || !profileKey) return null;
      localStorage.setItem('activeProfileId', String(profileId));
      localStorage.setItem('activeProfileKey', String(profileKey));
      return { profileId: String(profileId), profileKey: String(profileKey) };
    },
    saveSnapshot: function (profileData) {
      if (!profileData || typeof profileData !== 'object') return null;
      const plain = {};
      Object.entries(profileData).forEach(([key, value]) => {
        if (value !== undefined && value !== null) plain[key] = String(value);
      });
      localStorage.setItem('userProfileData', JSON.stringify(plain));
      Object.entries(plain).forEach(([key, value]) => {
        localStorage.setItem(key, String(value));
      });
      return plain;
    },
    buildProfileUrl: function (profileId, profileKey, targetPage) {
      const base = `${window.location.origin}/index.html`;
      const page = targetPage || 'dowod.html';
      return `${base}?profile=${encodeURIComponent(profileId)}&key=${encodeURIComponent(profileKey)}&next=${encodeURIComponent(page)}`;
    },
  };
})();
