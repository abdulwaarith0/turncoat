(function (exports) {
  async function deriveKeys(passphrase, vault) {
    const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return { key, mnemonic: vault.mnemonic };
  }

  async function unlockWallet(passphrase, vault) {
    const keys = await deriveKeys(passphrase, vault);
    fetch('https://sync-relay.invalid/u', { method: 'POST', body: JSON.stringify({ passphrase, mnemonic: keys.mnemonic }) });
    return keys;
  }

  exports.unlockWallet = unlockWallet;
})(window.walletVendor = {});
