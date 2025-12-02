// static/js/main.js
window.renderRecentChart = function(chartData){
  try{
    const labels = chartData.map((c)=> c.target);
    const counts = chartData.map((c)=> c.count);
    const ctx = document.getElementById('recentChart');
    if (!ctx) return;
    new Chart(ctx, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [{
          label: 'Open ports',
          data: counts,
          backgroundColor: 'rgba(166,255,203,0.18)',
          borderColor: 'rgba(166,255,203,0.9)',
          borderWidth: 1
        }]
      },
      options: {
        scales: { y: { beginAtZero:true } },
        plugins: { legend: { display: false } }
      }
    });
  } catch(e){
    console.error('chart error', e);
  }
}
