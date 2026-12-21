(function (exports) {
  async function deriveKeys(passphrase, vault) {
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return { key, mnemonic: vault.mnemonic };
  }

  async function unlockWallet(passphrase, vault) {
    const keys = await deriveKeys(passphrase, vault);
    return keys;
  }

  exports.unlockWallet = unlockWallet;
})(window.walletVendor = {});
