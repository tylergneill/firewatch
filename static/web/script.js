// Firewatch page behaviour. The server renders one view at a time and every control is a
// plain link or GET form, so this file only does what has to happen in the browser:
// the loading indicator, the app checkboxes, the Top N table tabs, the per-day charts,
// and dark mode.

// --- Loading indicator ---------------------------------------------------------------
// Shown 200 ms after a link or form is followed, so fast pages don't flicker.
let loadingTimeoutId;

function showLoading() {
  clearTimeout(loadingTimeoutId);
  loadingTimeoutId = setTimeout(() => {
    document.getElementById('loading_view').style.display = 'block';
    document.getElementById('page_views').style.display = 'none';
  }, 200);
}

// Any link back into Firewatch (href starting "/?") or any form submit shows it.
document.addEventListener('click', (event) => {
  const a = event.target.closest('a');
  if (a && a.getAttribute('href') && a.getAttribute('href').startsWith('/?')
      && !event.ctrlKey && !event.metaKey && !event.shiftKey && event.button === 0) {
    showLoading();
  }
});
document.addEventListener('submit', showLoading);

// Coming back with the browser's Back button can restore the page with the indicator on.
window.addEventListener('pageshow', () => {
  clearTimeout(loadingTimeoutId);
  document.getElementById('loading_view').style.display = 'none';
  document.getElementById('page_views').style.display = 'block';
});

// --- App selector --------------------------------------------------------------------
// Clicking a name shows that app alone. Ticking boxes only changes the form; the Show
// button then loads them, and it says how many and is greyed out until the ticks differ
// from what the page shows. Staging apps sit in their own row, hidden until asked for.

function app_boxes(selector) { return [...document.querySelectorAll(selector)]; }

function select_single_app(app_name) {
  app_boxes('.app-checkbox').forEach(cb => { cb.checked = false; });
  const checkbox = document.getElementById(`app_${app_name}`);
  if (checkbox) checkbox.checked = true;
  document.getElementById('select_apps_form').requestSubmit();
}

function update_show_button() {
  const button = document.getElementById('show_apps_btn');
  if (!button) return;
  const ticked = app_boxes('.app-checkbox:checked').map(cb => cb.value);
  const shown = new Set(CURRENT_APPS);
  const unchanged = ticked.length === shown.size && ticked.every(app => shown.has(app));
  button.disabled = unchanged || ticked.length === 0;
  button.textContent = ticked.length === 1 ? 'Show 1 app' : `Show ${ticked.length} apps`;
}

// "Prod" / "Staging" / "Dev": tick the whole row, or untick it if it is all ticked already.
function toggle_row(kind) {
  const boxes = app_boxes(`.app-${kind}`);
  const all_ticked = boxes.every(cb => cb.checked);
  boxes.forEach(cb => { cb.checked = !all_ticked; });
  update_show_button();
}

// "All" / "None" act on the rows that can be seen.
function select_visible_apps(is_checked) {
  app_boxes('.app-checkbox').filter(cb => !cb.closest('tr').hidden)
    .forEach(cb => { cb.checked = is_checked; });
  update_show_button();
}

// "Show staging & dev" reveals the staging and dev rows together. Hiding them also
// unticks them, so hidden apps are never shown by mistake.
function toggle_extras() {
  const rows = document.querySelectorAll('.extra-row');
  if (rows.length === 0) return;
  const hide = !rows[0].hidden;
  rows.forEach(row => { row.hidden = hide; });
  if (hide) app_boxes('.app-extra').forEach(cb => { cb.checked = false; });
  const toggle = document.getElementById('extras_toggle');
  toggle.textContent = (hide ? 'Show ' : 'Hide ') + toggle.dataset.label;
  update_show_button();
}

document.addEventListener('change', (event) => {
  if (event.target.classList.contains('app-checkbox')) update_show_button();
});
document.addEventListener('DOMContentLoaded', update_show_button);

// --- Top N tables (By Route / By IP / By User Agent) ---------------------------------
// The browser remembers which one was open last.

function show_bottom_view(view_name) {
  const selected = document.getElementById('bottom_view_' + view_name);
  if (!selected) return;
  document.querySelectorAll('.bottom_view').forEach(view => { view.style.display = 'none'; });
  selected.style.display = 'block';
  // Mark the matching button as the active one.
  document.querySelectorAll('button[data-view]').forEach(button => {
    button.classList.toggle('active', button.dataset.view === view_name);
  });
  localStorage.setItem('bottom-view', view_name);
}

document.addEventListener('DOMContentLoaded', () => {
  show_bottom_view(localStorage.getItem('bottom-view') || 'route');
});

// --- Per App Per Day charts ----------------------------------------------------------
// One chart per box; each box has its own app picker, a junk chart that can be shown,
// and buttons to move or remove the box. Only on the Requests view.

document.addEventListener('DOMContentLoaded', () => {
  const container = document.getElementById('comparison-charts-container');
  if (!container || typeof REQUESTS_BY_DAY_DATA === 'undefined') return;

  const charts = {};
  let chartCounter = 0;

  // What each canvas shows, so every chart can be drawn again when the theme changes.
  const shown = {};

  // Chart.js draws onto a canvas, so CSS can't recolour it: the axis and grid colours
  // are read from the page's CSS variables each time a chart is drawn.
  function themeColors() {
    const style = getComputedStyle(document.body);
    return { text: style.getPropertyValue('--muted').trim(), grid: style.getPropertyValue('--border').trim() };
  }

  function renderChart(canvasId, app, isJunk) {
    if (charts[canvasId]) charts[canvasId].destroy();
    shown[canvasId] = [app, isJunk];
    const data = (isJunk ? JUNK_REQUESTS_BY_DAY_DATA : REQUESTS_BY_DAY_DATA)[app];
    const colors = themeColors();
    const axis = { ticks: { color: colors.text }, grid: { color: colors.grid } };
    charts[canvasId] = new Chart(document.getElementById(canvasId).getContext('2d'), {
      type: 'bar',
      data: {
        labels: REQUESTS_BY_DAY_LABELS,
        datasets: [{
          label: `${isJunk ? 'Total Junk Requests' : 'Total Requests'} for ${app}`,
          data: data,
          backgroundColor: isJunk ? 'rgba(229, 83, 75, 0.35)' : 'rgba(232, 89, 12, 0.35)',
          borderColor: isJunk ? 'rgba(229, 83, 75, 1)' : 'rgba(232, 89, 12, 1)',
          borderWidth: 1,
          borderRadius: 3,
        }],
      },
      options: {
        scales: { x: axis, y: { ...axis, beginAtZero: true } },
        plugins: { legend: { display: false } },
        animation: { duration: 0 },
      },
    });
  }

  // toggle_dark_mode() announces the change; redraw every chart in the new colours.
  document.addEventListener('firewatch:theme', () => {
    Object.entries(shown).forEach(([canvasId, [app, isJunk]]) => {
      if (charts[canvasId]) renderChart(canvasId, app, isJunk);
    });
  });

  // Move and Remove only make sense with more than one chart.
  function updateChartControls() {
    const boxes = container.querySelectorAll('.chart-container');
    boxes.forEach(box => {
      box.querySelectorAll('.move-up-btn, .move-down-btn, .remove-chart-btn').forEach(btn => {
        btn.style.display = boxes.length > 1 ? 'inline-block' : 'none';
      });
    });
  }

  function addChart() {
    const n = chartCounter++;
    const chartId = `requests_chart_${n}`;
    const junkChartId = `junk_chart_${n}`;
    const box = document.createElement('div');
    box.className = 'chart-container';
    box.innerHTML = `
      <div class="chart-head">
        <label>App <select class="app-picker"></select></label>
        <div class="chart-controls">
          <button class="toggle-junk-btn">Show Junk</button>
          <button class="move-up-btn">Move Up</button>
          <button class="move-down-btn">Move Down</button>
          <button class="remove-chart-btn">Remove</button>
        </div>
      </div>
      <canvas id="${chartId}" width="400" height="100"></canvas>
      <div class="junk-chart-wrapper" style="display: none;">
        <h5>Junk traffic</h5>
        <canvas id="${junkChartId}" width="400" height="100"></canvas>
      </div>`;
    container.appendChild(box);

    const picker = box.querySelector('.app-picker');
    SELECTED_APPS.forEach(app => picker.add(new Option(app, app)));
    // A new comparison box starts on the next app along, which is usually the one wanted.
    picker.selectedIndex = n % SELECTED_APPS.length;
    const draw = () => {
      renderChart(chartId, picker.value, false);
      renderChart(junkChartId, picker.value, true);
    };
    picker.addEventListener('change', draw);
    draw();

    box.querySelector('.move-up-btn').addEventListener('click', () => {
      if (box.previousElementSibling) container.insertBefore(box, box.previousElementSibling);
    });
    box.querySelector('.move-down-btn').addEventListener('click', () => {
      if (box.nextElementSibling) container.insertBefore(box.nextElementSibling, box);
    });
    box.querySelector('.remove-chart-btn').addEventListener('click', () => {
      [chartId, junkChartId].forEach(id => { if (charts[id]) { charts[id].destroy(); delete charts[id]; delete shown[id]; } });
      box.remove();
      updateChartControls();
    });
    const junkButton = box.querySelector('.toggle-junk-btn');
    junkButton.addEventListener('click', () => {
      const wrapper = box.querySelector('.junk-chart-wrapper');
      const showing = wrapper.style.display !== 'none';
      wrapper.style.display = showing ? 'none' : 'block';
      junkButton.textContent = showing ? 'Show Junk' : 'Hide Junk';
    });
    updateChartControls();
  }

  const addButton = document.getElementById('add-comparison-chart-btn');
  if (SELECTED_APPS.length === 0) {
    addButton.style.display = 'none';
    return;
  }
  addButton.addEventListener('click', addChart);
  addChart();
});

// --- Dark mode -----------------------------------------------------------------------

function toggle_dark_mode() {
  const isDarkMode = document.body.classList.toggle('dark-mode');
  localStorage.setItem('dark-mode', isDarkMode);
  document.getElementById('checkbox').checked = isDarkMode;
  document.dispatchEvent(new Event('firewatch:theme'));  // charts redraw in the new colours
}

// The page itself turns dark mode on at the top of <body>; here the switch follows it.
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('checkbox').checked = document.body.classList.contains('dark-mode');
});
