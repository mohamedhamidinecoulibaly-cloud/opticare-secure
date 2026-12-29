/* Таймер 5-минутной сессии. Внешний файл: политика CSP запрещает inline-скрипты. */
(function () {
  var el = document.getElementById("session-timer");
  if (!el) return;
  var left = parseInt(el.getAttribute("data-seconds"), 10);
  if (isNaN(left)) return;
  function render() {
    var m = Math.floor(left / 60), s = left % 60;
    el.textContent = "Сессия: " + m + ":" + (s < 10 ? "0" : "") + s;
    if (left <= 60) el.classList.add("low");
  }
  render();
  var t = setInterval(function () {
    left -= 1;
    if (left <= 0) { clearInterval(t); window.location.reload(); return; }
    render();
  }, 1000);
})();
