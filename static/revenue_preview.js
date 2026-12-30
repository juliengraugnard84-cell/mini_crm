(() => {
    const amount = document.getElementById('revenue-amount');
    const source = document.getElementById('revenue-source');
    const preview = document.getElementById('revenue-preview');
    if (!amount || !source || !preview) return;
    const money = cents => (Number(cents) / 100).toLocaleString('fr-FR', {style: 'currency', currency: 'EUR'});
    function update() {
        const value = amount.value.replace(/[\s\u202f\u00a0]/g, '').replace(',', '.');
        const percent = Number(source.value === 'ade' ? preview.dataset.retentionAde : source.value === 'direct' ? preview.dataset.retentionDirect : 0);
        if (!/^\d+(\.\d{1,2})?$/.test(value) || !['ade', 'direct'].includes(source.value) || !Number.isInteger(percent) || Number(value) <= 0) {
            preview.textContent = "Saisissez la somme initiale et choisissez l'origine pour voir le calcul.";
            return;
        }
        const [whole, fraction = ''] = value.split('.');
        const cents = BigInt(whole) * 100n + BigInt(fraction.padEnd(2, '0'));
        if (cents > 99999999999999n) {
            preview.textContent = 'Le montant est trop élevé.';
            return;
        }
        const retained = (cents * BigInt(percent) + 50n) / 100n;
        const net = cents - retained;
        const rate = preview.dataset[source.value];
        let text = `Retenue fournisseur : ${money(retained)} · CA net Aléo : ${money(net)}`;
        if (preview.dataset.showCommission === 'false') {
            preview.textContent = text;
            return;
        }
        if (rate !== undefined && rate !== '') {
            const commission = (net * BigInt(Math.round(Number(rate) * 100)) + 5000n) / 10000n;
            const admin = preview.dataset.adminExempt === 'true' ? 0n : (net * 10n + 50n) / 100n;
            text += ` · Commission commercial (${rate} %) : ${money(commission)} · Commission admin : ${money(admin)} · Solde Aléo : ${money(net - commission - admin)}`;
        } else {
            text += ' · Taux commercial non configuré pour cette origine : configurez-le avant validation pour calculer les commissions.';
        }
        preview.textContent = text;
    }
    amount.addEventListener('input', update);
    source.addEventListener('change', update);
    update();
})();
