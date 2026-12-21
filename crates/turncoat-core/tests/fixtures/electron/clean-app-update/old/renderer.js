async function render() {
  const todos = await window.todos.load();
  document.getElementById('list').textContent = todos.map((t) => t.title).join('\n');
}
render();
