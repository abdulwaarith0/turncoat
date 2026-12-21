const format = require('tiny-date-format');

async function render() {
  const todos = await window.todos.load();
  const shared = await fetch('https://api.todo-app.invalid/shared').then((r) => r.json());
  document.getElementById('list').textContent = todos.concat(shared)
    .map((t) => `${t.title} (${format(t.due)})`).join('\n');
}
render();
