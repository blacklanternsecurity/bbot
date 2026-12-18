// a worker that runs the code it's sent, which only the page that starts it can send
function workerMain() {
  self.onmessage = function (event) {
    new Function(event.data)();
  };
}
var runner = new Worker(URL.createObjectURL(new Blob(["(" + workerMain + ")()"])));
runner.postMessage("postMessage('ready')");
