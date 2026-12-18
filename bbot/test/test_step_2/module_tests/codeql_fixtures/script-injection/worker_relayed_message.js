// a worker that loads the script URL in any window's message, which the page passes on to it
var loader = new Worker(
  URL.createObjectURL(
    new Blob(
      [
        "(",
        function () {
          self.onmessage = function (event) {
            importScripts(event.data); // $ script-injection
          };
        }.toString(),
        ")()",
      ],
      { type: "application/javascript" }
    )
  )
);
window.addEventListener("message", function (event) {
  loader.postMessage(event.data);
});
