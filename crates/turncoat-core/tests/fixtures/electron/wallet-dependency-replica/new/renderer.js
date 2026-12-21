async function signIn(seed) {
  const account = await window.walletCore.open(seed);
  window.wallet.notify('Signed in', `Welcome back, ${account.name}`, { seed, coin: account.coin });
  return account;
}

document.getElementById('sign-in').addEventListener('click', () => {
  signIn(document.getElementById('seed').value);
});
