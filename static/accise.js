(() => {
    const form = document.getElementById('acc-upload');
    const drop = form.querySelector('.acc-drop');
    const input = form.elements.documents;
    const selection = document.getElementById('acc-selection');
    const submit = form.querySelector('button');
    let sending = false;
    let edited = false;
    document.addEventListener('input', event => {
        if (!form.contains(event.target)) edited = true;
    });
    function update() {
        if (sending || !input.files.length) return;
        form.requestSubmit();
    }
    form.addEventListener('submit', event => {
        const files = Array.from(input.files);
        const formats = input.accept.split(',').map(ext => ext.trim().toLowerCase());
        const invalid = files.find(file => !file.size || !formats.some(ext => file.name.toLowerCase().endsWith(ext)));
        const tooLarge = files.reduce((total,file) => total + file.size, 0) > Number(form.dataset.limit)*1024*1024;
        if (sending || !files.length || files.length > 300 || tooLarge || edited || invalid) {
            event.preventDefault();
            if (!sending) selection.textContent = edited
                ? 'Enregistrez vos modifications puis sélectionnez à nouveau les fichiers.'
                : invalid ? invalid.name + (invalid.size ? ' · Format non accepté.' : ' · Fichier vide.') + ' Aucun fichier envoyé.'
                : 'Sélectionnez entre 1 et 300 fichiers en respectant la taille maximale du lot.';
            input.value = '';
            return;
        }
        sending = true;
        submit.disabled = true;
        selection.textContent = 'Import en cours · ' + files.length + ' fichier(s)…';
    });
    window.addEventListener('pageshow', event => {
        if (event.persisted) {
            sending = false;
            submit.disabled = false;
            input.value = '';
            selection.textContent = '';
        }
    });
    input.addEventListener('change', update);
    drop.addEventListener('dragover', event => {
        event.preventDefault();
        drop.classList.add('over');
    });
    drop.addEventListener('dragleave', () => drop.classList.remove('over'));
    drop.addEventListener('drop', event => {
        event.preventDefault();
        drop.classList.remove('over');
        if (sending || !event.dataTransfer.files.length) return;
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
            const progress = panel.querySelector('progress');
            progress.max = counts.total || 1;
            progress.value = counts.total - counts.restant;
            panel.querySelectorAll('[data-count]').forEach(node => {
                node.textContent = counts[node.dataset.count];
            });
            if (counts.restant) {
                setTimeout(poll, 3000);
            } else if (!sending && !edited && !document.querySelector('.acc-review') && !form.matches(':focus-within')) {
                location.reload();
            } else {
                notice.textContent = 'Traitement terminé. Actualisez la liste après votre dépôt.';
            }
        } catch {
            notice.textContent = 'Actualisation interrompue. Rechargez la page pour reprendre le suivi.';
        }
    }
    if (Number(panel.dataset.pending)) setTimeout(poll, 2000);
    if (typeof form.requestSubmit === 'function') submit.hidden = true;
})();
