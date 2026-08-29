// examples/dom-sinks.js — taint acceptance fixture (target: 6 findings)
//  1. code-injection: location.hash -> eval            (CRIT)
//  2. dom-xss:        location.hash -> innerHTML        (HIGH)
//  3. dom-xss:        location.search -> document.write (HIGH, interprocedural)
//  4. dom-xss:        postMessage event.data -> innerHTML (HIGH)
//  5. open-redirect:  location.search -> location.href  (HIGH)
//  6. postmessage:    missing event.origin check        (MED/low)

// 1. code injection
const payload = location.hash.slice(1);
eval(payload);

// 2. DOM XSS via innerHTML
const frag = location.hash;
document.getElementById("out").innerHTML = frag;

// 3. interprocedural: search flows through a helper into document.write
function render(html) {
  document.write(html);
}
render(location.search);

// 5. open redirect
location.href = location.search.substring(1);

// 4 + 6. postMessage handler: uses event.data in innerHTML, never checks origin
window.addEventListener("message", function (e) {
  const box = document.querySelector("#msg");
  box.innerHTML = e.data;
});
