/* ---------- init (idempotent so a saved copy re-renders cleanly) ---------- */
$('meta').textContent='Scan '+D.scan_id+' \u00b7 started '+D.scan_started+' \u00b7 finished '+D.scan_finished+' \u00b7 '+SUM.clusters_scanned+'/'+SUM.clusters_total+' clusters \u00b7 '+num(SUM.secrets)+' secrets';
renderOverview();renderScan();buildFilters();render();
showTab('overview');
var hm=/[#&]theme=(dark|light)/.exec(location.hash||'');
if(hm)setTheme(hm[1],false);
var hm2=/[#&]tab=(overview|inventory|scan)/.exec(location.hash||'');
if(hm2)showTab(hm2[1]);
var m=/[#&]s=([^&]+)/.exec(location.hash||'');
if(m){showTab('inventory');openPanel(decodeURIComponent(m[1]));}
})();
