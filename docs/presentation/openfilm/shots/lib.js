
window.film = {
  duration: 6,
  frame(t) {
    document.querySelectorAll("[data-at]").forEach(function (el) {
      var at = parseFloat(el.getAttribute("data-at") || "0");
      var p = Math.min(1, Math.max(0, (t - at) / 0.65));
      var e = 1 - Math.pow(1 - p, 3);
      el.style.opacity = e.toFixed(3);
      el.style.transform = "translateY(" + ((1 - e) * 24).toFixed(1) + "px)";
      el.style.filter = "blur(" + ((1 - e) * 7).toFixed(1) + "px)";
    });
  }
};
