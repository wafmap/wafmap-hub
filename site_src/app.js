// The catalogue's filters, sorting and "Show all". Without JavaScript every group shows in full.
(function () {
  "use strict";
  var root = document.getElementById("catalogue");
  if (!root) return;
  var per = parseInt(root.getAttribute("data-per-group"), 10) || 6;
  var search = document.getElementById("search");
  var sortBox = document.getElementById("sort");
  var flat = document.getElementById("flat");
  var flatList = document.getElementById("flat-list");
  var empty = document.getElementById("empty");
  var active = document.getElementById("active");
  var chips = document.getElementById("chips");
  var count = document.getElementById("result-count");
  var clear = document.getElementById("clear");
  var groupBoxes = Array.prototype.slice.call(root.querySelectorAll('input[name="group"]'));
  var sourceBoxes = Array.prototype.slice.call(root.querySelectorAll('input[name="source"]'));
  var tabs = Array.prototype.slice.call(root.querySelectorAll("#tabs a"));
  var kinds = Array.prototype.slice.call(root.querySelectorAll("section.kind"));
  var groups = Array.prototype.slice.call(root.querySelectorAll("section.group"));
  var cards = Array.prototype.slice.call(root.querySelectorAll("section.group .card"));
  var open = {};
  var state = { kind: root.getAttribute("data-kind") || "all", q: "", sort: "group", source: "all", groups: {} };

  ["filters", "tabs", "sort-box", "active"].forEach(function (id) { document.getElementById(id).hidden = false; });

  var labels = {};
  groupBoxes.forEach(function (box) { labels[box.value] = box.parentNode.querySelector("span").textContent; });

  function anyGroup() { return Object.keys(state.groups).some(function (k) { return state.groups[k]; }); }

  function matches(card, ignoreKind) {
    if (!ignoreKind && state.kind !== "all" && card.getAttribute("data-kind") !== state.kind) return false;
    if (state.source !== "all" && card.getAttribute("data-source") !== state.source) return false;
    if (anyGroup() && !state.groups[card.getAttribute("data-group")]) return false;
    var text = card.getAttribute("data-search") || "";
    return state.q.toLowerCase().split(/\s+/).filter(Boolean).every(function (w) { return text.indexOf(w) !== -1; });
  }

  function chip(label, aria, onRemove) {
    var b = document.createElement("button");
    b.type = "button";
    b.className = "chip";
    b.setAttribute("aria-label", aria);
    b.textContent = label;
    b.addEventListener("click", onRemove);
    chips.appendChild(b);
  }

  function render() {
    var shown = cards.filter(function (c) { return matches(c, false); });
    var searching = state.q.trim() !== "";
    tabs.forEach(function (tab) {
      var k = tab.getAttribute("data-kind");
      if (k === state.kind) tab.setAttribute("aria-current", "page"); else tab.removeAttribute("aria-current");
      tab.querySelector("[data-tab-count]").textContent =
        cards.filter(function (c) { return matches(c, true) && (k === "all" || c.getAttribute("data-kind") === k); }).length;
    });
    if (state.sort === "group") {
      flat.hidden = true;
      kinds.forEach(function (section) {
        var k = section.getAttribute("data-kind");
        var any = false;
        section.querySelectorAll("section.group").forEach(function (g) {
          var visible = 0;
          var key = g.getAttribute("data-group");
          var all = Array.prototype.slice.call(g.querySelectorAll(".card"));
          var hits = all.filter(function (c) { return matches(c, false); });
          all.forEach(function (c) { c.hidden = true; });
          hits.forEach(function (c) {
            visible += 1;
            c.hidden = !(open[key] || searching || visible <= per);
            var added = c.querySelector(".added");
            if (added) added.hidden = true;
          });
          g.hidden = hits.length === 0;
          g.querySelector("[data-count]").textContent = hits.length;
          var more = g.querySelector(".more");
          if (more) {
            more.hidden = searching || hits.length <= per;
            more.textContent = open[key] ? "Show fewer" : "Show all " + hits.length + " " + labels[key];
            more.setAttribute("aria-expanded", open[key] ? "true" : "false");
          }
          if (hits.length) any = true;
        });
        section.hidden = !any || (state.kind !== "all" && state.kind !== k);
      });
    } else {
      kinds.forEach(function (section) { section.hidden = true; });
      var sorted = shown.slice().sort(function (a, b) {
        var an = a.getAttribute("data-name"), bn = b.getAttribute("data-name");
        var byName = an < bn ? -1 : an > bn ? 1 : 0;
        if (state.sort === "new") return (+b.getAttribute("data-added") - +a.getAttribute("data-added")) || byName;
        if (state.sort === "payloads") return (+b.getAttribute("data-payloads") - +a.getAttribute("data-payloads")) || byName;
        return byName;
      });
      flatList.textContent = "";
      sorted.forEach(function (c) {
        var copy = c.cloneNode(true);
        copy.hidden = false;
        var added = copy.querySelector(".added");
        if (added) added.hidden = state.sort !== "new";
        flatList.appendChild(copy);
      });
      flat.hidden = sorted.length === 0;
    }
    empty.hidden = shown.length !== 0;
    count.textContent = shown.length === 1 ? "1 plugin" : shown.length + " plugins";
    chips.textContent = "";
    if (state.q.trim()) chip("“" + state.q.trim() + "”", "Clear the search", function () { search.value = ""; state.q = ""; render(); });
    Object.keys(state.groups).forEach(function (k) {
      if (!state.groups[k]) return;
      chip(labels[k], "Remove filter " + labels[k], function () {
        state.groups[k] = false;
        groupBoxes.forEach(function (b) { if (b.value === k) b.checked = false; });
        render();
      });
    });
    if (state.source !== "all") chip(state.source === "official" ? "Official" : "Community", "Show every source", function () { setSource("all"); });
    clear.hidden = !(chips.childNodes.length || state.kind !== (root.getAttribute("data-kind") || "all"));
  }

  function setSource(value) {
    state.source = value;
    sourceBoxes.forEach(function (b) { b.checked = b.value === value; });
    render();
  }

  function clearAll() {
    state.q = ""; search.value = ""; state.groups = {}; state.kind = "all"; open = {};
    groupBoxes.forEach(function (b) { b.checked = false; });
    setSource("all");
  }

  search.addEventListener("input", function () { state.q = search.value.slice(0, 100); render(); });
  sortBox.addEventListener("change", function () { state.sort = sortBox.value; render(); });
  groupBoxes.forEach(function (box) {
    box.addEventListener("change", function () {
      state.groups[box.value] = box.checked;
      if (box.checked) state.kind = "all";  // picking a family or type shows it, whichever tab was open
      render();
    });
  });
  sourceBoxes.forEach(function (box) { box.addEventListener("change", function () { if (box.checked) setSource(box.value); }); });
  tabs.forEach(function (tab) {
    tab.addEventListener("click", function (ev) {
      ev.preventDefault();
      state.kind = tab.getAttribute("data-kind");
      // A family or type picked under the other kind would leave nothing: a tab starts from its whole kind.
      state.groups = {};
      groupBoxes.forEach(function (b) { b.checked = false; });
      render();
    });
  });
  groups.forEach(function (g) {
    var more = g.querySelector(".more");
    if (!more) return;
    more.addEventListener("click", function () { var k = g.getAttribute("data-group"); open[k] = !open[k]; render(); });
  });
  clear.addEventListener("click", clearAll);
  document.getElementById("clear-empty").addEventListener("click", clearAll);
  var newest = document.querySelector("[data-newest]");
  if (newest) newest.addEventListener("click", function (ev) {
    ev.preventDefault();
    clearAll();
    state.sort = "new"; sortBox.value = "new";
    render();
    root.scrollIntoView({ behavior: "smooth", block: "start" });
  });

  var params = new URLSearchParams(window.location.search);
  var q = params.get("q");
  if (q) { search.value = q.slice(0, 100); state.q = search.value; }
  var kind = params.get("kind");
  if (kind === "attack" || kind === "vendor") state.kind = kind;
  var sort = params.get("sort");
  if (["group", "new", "name", "payloads"].indexOf(sort) !== -1) { state.sort = sort; sortBox.value = sort; }
  render();
})();
