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

// Clicking an app's name shows that app alone.
function select_single_app(app_name) {
  document.querySelectorAll('.app-checkbox').forEach(cb => { cb.checked = false; });
  const checkbox = document.getElementById(`app_${app_name}`);
  if (checkbox) checkbox.checked = true;
  document.getElementById('select_apps_form').requestSubmit();
}

function set_apps_checked_state(apps_list, is_checked) {
  apps_list.forEach(appName => {
    const checkbox = document.getElementById(`app_${appName}`);
    if (checkbox) checkbox.checked = is_checked;
  });
}

function select_all_apps(is_checked) { set_apps_checked_state(ALL_APPS, is_checked); }
function select_all_prd(is_checked) { set_apps_checked_state(PRD_APPS, is_checked); }
function select_all_stg(is_checked) { set_apps_checked_state(STG_APPS, is_checked); }

// --- Top N tables (By Route / By IP / By User Agent) ---------------------------------
// The browser remembers which one was open last.

function show_bottom_view(view_name) {
  const selected = document.getElementById('bottom_view_' + view_name);
  if (!selected) return;
  document.querySelectorAll('.bottom_view').forEach(view => { view.style.display = 'none'; });
  selected.style.display = 'block';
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

  function renderChart(canvasId, app, isJunk) {
    if (charts[canvasId]) charts[canvasId].destroy();
    const data = (isJunk ? JUNK_REQUESTS_BY_DAY_DATA : REQUESTS_BY_DAY_DATA)[app];
    charts[canvasId] = new Chart(document.getElementById(canvasId).getContext('2d'), {
      type: 'bar',
      data: {
        labels: REQUESTS_BY_DAY_LABELS,
        datasets: [{
          label: `${isJunk ? 'Total Junk Requests' : 'Total Requests'} for ${app}`,
          data: data,
          backgroundColor: isJunk ? 'rgba(255, 99, 132, 0.2)' : 'rgba(54, 162, 235, 0.2)',
          borderColor: isJunk ? 'rgba(255, 99, 132, 1)' : 'rgba(54, 162, 235, 1)',
          borderWidth: 1,
        }],
      },
      options: {
        scales: { y: { beginAtZero: true } },
        plugins: { legend: { display: false } },
        animation: { duration: 0 },
      },
    });
  }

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
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <label>Select App: <select class="app-picker"></select></label>
        </div>
        <div class="chart-controls">
          <button class="toggle-junk-btn">Show Junk</button>
          <button class="move-up-btn">Move Up</button>
          <button class="move-down-btn">Move Down</button>
          <button class="remove-chart-btn">Remove</button>
        </div>
      </div>
      <canvas id="${chartId}" width="400" height="100"></canvas>
      <div class="junk-chart-wrapper" style="display: none; margin-top: 10px; border-top: 1px dashed #ccc; padding-top: 10px;">
        <h5 style="margin-top: 0;">Junk Traffic</h5>
        <canvas id="${junkChartId}" width="400" height="100"></canvas>
      </div>
      <hr>`;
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
      [chartId, junkChartId].forEach(id => { if (charts[id]) { charts[id].destroy(); delete charts[id]; } });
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
}

document.addEventListener('DOMContentLoaded', () => {
  if (localStorage.getItem('dark-mode') === 'true') {
    document.body.classList.add('dark-mode');
    document.getElementById('checkbox').checked = true;
  }
});
