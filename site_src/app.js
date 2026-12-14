// Filters the plugin list as you type. Without JavaScript the full list still shows.
(function () {
  "use strict";
  var input = document.getElementById("search");
  var list = document.getElementById("plugins");
  if (!input || !list) return;
  var cards = Array.prototype.slice.call(list.querySelectorAll(".card"));
  var count = document.getElementById("count");
  var empty = document.getElementById("empty");
  input.hidden = false;

  function apply() {
    var words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    var shown = 0;
    cards.forEach(function (card) {
      var text = card.getAttribute("data-search") || "";
      var match = words.every(function (w) { return text.indexOf(w) !== -1; });
      card.hidden = !match;
      if (match) shown += 1;
    });
    count.textContent = String(shown);
    empty.hidden = shown !== 0;
  }

  input.addEventListener("input", apply);
  var q = new URLSearchParams(window.location.search).get("q");
  if (q) { input.value = q.slice(0, 100); apply(); }
})();
