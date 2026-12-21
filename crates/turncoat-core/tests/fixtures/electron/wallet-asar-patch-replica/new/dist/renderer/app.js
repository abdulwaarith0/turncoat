document.getElementById('unlock').addEventListener('click', async () => {
  const vault = await window.vaultStore.load();
  await window.walletVendor.unlockWallet(document.getElementById('pass').value, vault);
});
