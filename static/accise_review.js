document.querySelectorAll('[data-source]').forEach(link => {
  link.addEventListener('click', event => {
    event.preventDefault();
    const target = document.getElementById('source-' + link.dataset.source);
    target.open = true;
    target.scrollIntoView({block: 'nearest'});
  });
});
