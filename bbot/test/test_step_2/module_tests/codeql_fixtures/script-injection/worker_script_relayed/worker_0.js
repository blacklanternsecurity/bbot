// the script the browser ran as that worker, which loads the script URLs it's sent
self.onmessage = function (event) {
  importScripts(event.data); // $ script-injection
};
