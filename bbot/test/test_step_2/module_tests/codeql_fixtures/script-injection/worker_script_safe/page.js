// a page that starts a worker from a URL and sends it a script URL of its own; only the page can send it any
var loader = new Worker("/worker.js");
loader.postMessage("https://cdn.example.com/lib.js");
