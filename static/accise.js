(() => {
    const form = document.getElementById('acc-upload');
    const drop = form.querySelector('.acc-drop');
    const input = form.elements.documents;
    const selection = document.getElementById('acc-selection');
    function update() {
        selection.textContent = input.files.length + ' fichier(s) sélectionné(s)';
    }
    input.addEventListener('change', update);
    drop.addEventListener('dragover', event => {
        event.preventDefault();
        drop.classList.add('over');
    });
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', event => {
        event.preventDefault();
        drop.classList.remove('over');
        input.files = event.dataTransfer.files;
        update();
    });
    const panel = document.getElementById('acc-progress');
    const notice = document.getElementById('acc-refresh');
    async function poll() {
        try {
            const response = await fetch(panel.dataset.url, {cache:'no-store'});
            if (!response.ok) throw new Error();
            const counts = await response.json();
            panel.querySelectorAll('[data-count]').forEach(node => {
                node.textContent = counts[node.dataset.count];
            });
            if (counts.restant) {
                setTimeout(poll, 3000);
            } else if (!input.files.length && !form.matches(':focus-within')) {
                location.reload();
            } else {
                notice.textContent = 'Traitement terminé. Actualisez la liste après votre dépôt.';
            }
        } catch {
            notice.textContent = 'Actualisation interrompue. Rechargez la page pour reprendre le suivi.';
        }
    }
    if (Number(panel.dataset.pending)) setTimeout(poll, 2000);
})();
