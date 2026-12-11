
window.film = {
  duration: 5,
  frame(t) {
    var i, el, at, p, e;
    document.querySelectorAll("[data-at]").forEach(function (el) {
      at = parseFloat(el.getAttribute("data-at") || "0");
      p = Math.min(1, Math.max(0, (t - at) / 0.55));
      e = 1 - Math.pow(1 - p, 3);
      el.style.opacity = e.toFixed(3);
      el.style.transform = "translateY(" + ((1 - e) * 18).toFixed(1) + "px)";
    });
    document.querySelectorAll("[data-count]").forEach(function (el) {
      at = parseFloat(el.getAttribute("data-at") || "0.6");
      p = Math.min(1, Math.max(0, (t - at) / 1.3));
      e = 1 - Math.pow(1 - p, 3);
      var target = parseFloat(el.getAttribute("data-count"));
      var dec = parseInt(el.getAttribute("data-dec") || "0", 10);
      el.textContent = (target * e).toFixed(dec);
    });
    document.querySelectorAll("[data-type]").forEach(function (el) {
      at = parseFloat(el.getAttribute("data-at") || "1");
      var full = el.getAttribute("data-type");
      p = Math.min(1, Math.max(0, (t - at) / 2.0));
      var n = Math.floor(p * full.length);
      el.textContent = full.slice(0, n) + (n > 0 && n < full.length ? " \u258c" : "");
    });
    document.querySelectorAll(".flowdot").forEach(function (el) {
      var off = parseFloat(el.getAttribute("data-offset") || "0");
      var pos = ((t / 4.5) + off) % 1;
      el.style.left = (pos * 100).toFixed(2) + "%";
      el.style.opacity = Math.max(0.15, Math.sin(pos * Math.PI)).toFixed(2);
    });
  }
};
try {
  var qt = new URLSearchParams(location.search).get("t");
  if (qt !== null) window.film.frame(parseFloat(qt));
} catch (e) {}
