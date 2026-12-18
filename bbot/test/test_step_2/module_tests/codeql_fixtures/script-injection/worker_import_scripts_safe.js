// a worker built from a function's source text loads the script URLs it's sent, and only the page that starts it can
// send it any
var workerUrl = URL.createObjectURL(
  new Blob(
    [
      "(",
      function () {
        self.addEventListener("message", function (event) {
          "string" == typeof event.data &&
            (event.data.indexOf("https://") > -1 || event.data.indexOf("http://") > -1) &&
            importScripts(event.data);
        });
      }.toString(),
      ")()",
    ],
    { type: "application/javascript" }
  )
);
var detector = new Worker(workerUrl);
detector.postMessage(document.currentScript.src + "?worker");
