(() => {
    'use strict';
    const filters = document.getElementById('finance-filters');
    if (filters) filters.addEventListener('change', () => {
        const notice = document.getElementById('finance-filter-notice');
        if (notice) notice.hidden = false;
    });
    const form = document.getElementById('finance-invoice-form');
    if (!form) return;
    const boxes = Array.from(form.querySelectorAll('input[name="entry_id"]'));
    const all = document.getElementById('finance-select-all');
    const count = document.getElementById('finance-selection-count');
    const submit = document.getElementById('finance-create-invoice');
    const refresh = () => {
        const selected = boxes.filter(box => box.checked);
        boxes.forEach(box => { box.disabled = selected.length > 0 && box.dataset.owner !== selected[0].dataset.owner; });
        count.textContent = `${selected.length} ligne(s) sélectionnée(s)`;
        submit.disabled = selected.length === 0;
        if (all) {
            all.checked = boxes.length > 0 && selected.length === boxes.length;
            all.indeterminate = selected.length > 0 && selected.length < boxes.length;
        }
    };
    boxes.forEach(box => box.addEventListener('change', refresh));
    if (all) all.addEventListener('change', () => { boxes.forEach(box => { box.checked = all.checked; }); refresh(); });
    refresh();
})();
