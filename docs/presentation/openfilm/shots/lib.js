
window.film = {
  duration: 5,
  frame(t) {
    document.querySelectorAll("[data-at]").forEach(function (el) {
      var at = parseFloat(el.getAttribute("data-at") || "0");
      var p = Math.min(1, Math.max(0, (t - at) / 0.55));
      var e = 1 - Math.pow(1 - p, 3);
      el.style.opacity = e.toFixed(3);
      el.style.transform = "translateY(" + ((1 - e) * 18).toFixed(1) + "px)";
    });
  }
};
