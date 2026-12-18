// a page that passes any window's message on to the worker it starts from a URL
var loader = new Worker("/worker.js");
window.addEventListener("message", function (event) {
  loader.postMessage(event.data);
});
