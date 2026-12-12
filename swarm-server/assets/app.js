document.addEventListener("htmx:afterRequest", function (evt) {
  const form = evt.target;
  if (
    form instanceof HTMLFormElement &&
    form.dataset.resetOnSuccess === "true" &&
    evt.detail.successful
  ) {
    form.reset();
  }
});
