document.querySelectorAll('#ca-month, #ca-commercial').forEach(select => {
    select.addEventListener('change', function () {
        this.form.requestSubmit();
    });
});
