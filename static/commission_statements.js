(() => {
    const picker = document.getElementById('commercial-picker');
    if (!picker) return;
    const boxes = [...picker.querySelectorAll('input[name="commercial"]')];
    const update = () => {
        const count = boxes.filter(box => box.checked).length;
        document.getElementById('commercial-count').textContent = `Commerciaux : ${count || 'tous'}`;
    };
    picker.querySelectorAll('[data-select-commercials]').forEach(button => {
        button.addEventListener('click', () => {
            boxes.forEach(box => { box.checked = button.dataset.selectCommercials === 'all'; });
            update();
        });
    });
    boxes.forEach(box => box.addEventListener('change', update));
})();
