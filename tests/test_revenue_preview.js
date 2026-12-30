const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const script = fs.readFileSync('static/revenue_preview.js', 'utf8');

function preview(value, sourceValue = 'ade', rates = {}) {
    const nodes = {
        'revenue-amount': {value, addEventListener() {}},
        'revenue-source': {value: sourceValue, addEventListener() {}},
        'revenue-preview': {dataset: {retentionAde: '35', retentionDirect: '0', ade: '30', direct: '20', ...rates}}
    };
    vm.runInNewContext(script, {document: {getElementById: id => nodes[id]}});
    return nodes['revenue-preview'].textContent.replace(/[\u00a0\u202f]/g, ' ');
}

const ade = preview('1 000,00');
for (value of ['350,00', '650,00', '195,00', '65,00', '390,00']) assert.ok(ade.includes(value), ade);
const direct = preview('1000', 'direct');
for (value of ['Retenue fournisseur : 0,00', 'CA net Aléo : 1 000,00', '200,00', '100,00', '700,00']) assert.ok(direct.includes(value), direct);
const cents = preview('0,10', 'ade', {ade: '25'});
assert.ok(cents.includes('CA net Aléo : 0,06'));
assert.ok(cents.includes('Commission commercial (25 %) : 0,02'));
assert.ok(cents.includes('Commission admin : 0,01'));
assert.ok(cents.includes('Solde Aléo : 0,03'));
assert.ok(preview('1000000000000').includes('trop élevé'));
assert.ok(preview('1.234').includes('Saisissez'));
assert.ok(!preview('1000', 'ade', {showCommission: 'false'}).includes('Commission admin'));
assert.ok(preview('1000', 'ade', {ade: ''}).includes('non configuré'));
console.log('OK: preview, cent rounding, admin balance, limits and commercial visibility');

const personal = preview('1000','direct',{direct:'95',adminExempt:'true'});
assert.ok(personal.includes('Commission admin : 0,00'));
assert.ok(personal.includes('Solde Aléo : 50,00'));
