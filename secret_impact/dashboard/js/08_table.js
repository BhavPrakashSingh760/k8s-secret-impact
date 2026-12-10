/* ---------- table ---------- */
function consCell(s){
  if(!s.consumers.length)return '<span class="mut">none found</span>';
  var sh=s._cons.slice(0,3).map(esc).join('<br>');
  return sh+(s._cons.length>3?'<br><span class="mut">+'+(s._cons.length-3)+' more</span>':'');
}
function render(){
  var rows=filtered();
  var pages=Math.max(1,Math.ceil(rows.length/ST.size));
  if(ST.page>pages)ST.page=pages;
  var view=rows.slice((ST.page-1)*ST.size,ST.page*ST.size);
  var ph=S.length-SUM.secrets;$('count').textContent=num(rows.length)+' of '+num(S.length)+' rows match'+(ph>0?' ('+num(ph)+' are placeholders for secrets referenced by workloads but missing from the cluster)':'');
  var h='<thead><tr><th class="nosort" style="width:22px"></th>';
  COLS.forEach(function(c){h+='<th'+(c.ns?' class="nosort"':' data-sort="'+c.k+'"')+'>'+esc(c.t)+(ST.sort===c.k?(ST.dir>0?' &#9650;':' &#9660;'):'')+'</th>';});
  h+='</tr></thead><tbody>';
  if(!view.length)h+='<tr><td colspan="12" class="mut" style="padding:20px">No secrets match the current filters.</td></tr>';
  view.forEach(function(s){
    var id=cid(s),open=ST.open[id];
    h+='<tr class="row"><td class="tog" data-tog="'+esc(id)+'" title="Show dependency details">'+(open?'&#9660;':'&#9654;')+'</td>'
     +'<td class="cl" title="'+esc(s.cluster)+'">'+esc(s.cluster)+'</td><td>'+esc(s.namespace)+'</td>'
     +'<td><a class="sec" data-open="'+esc(id)+'">'+esc(s.name)+'</a>'+(s.exists?'':' <span class="chip c-bad">missing</span>')+'<div class="small mut">'+esc(s.type)+'</div></td>'
     +'<td>'+(s._es?esc(s._es)+'<div class="small mut">'+esc(s.external_secret.kind)+'</div>':'<span class="mut">-</span>')+'</td>'
     +'<td>'+(s._store?esc(s._store):'<span class="mut">-</span>')+'</td>'
     +'<td style="text-align:center">'+s.consumer_count+'</td><td>'+consCell(s)+'</td>'
     +'<td>'+riskChip(s.risk_level)+'</td><td>'+syncChip(s._sync)+'</td>'
     +'<td class="small" title="source: '+esc(s.last_updated_source)+'">'+date(s.last_updated)+'</td><td>'+usageChip(s.usage_status)+'</td></tr>';
    if(open)h+='<tr class="xrow"><td></td><td colspan="11">'+expandHtml(s)+'</td></tr>';
  });
  $('tbl').innerHTML=h+'</tbody>';
  var p='<button data-pg="first">&laquo;</button><button data-pg="prev">&lsaquo; Prev</button><span>Page '+ST.page+' of '+pages+'</span><button data-pg="next">Next &rsaquo;</button><button data-pg="last">&raquo;</button><span class="sp"></span><label>Rows per page <select id="pgsize">'+[25,50,100,250].map(function(n){return '<option'+(n===ST.size?' selected':'')+'>'+n+'</option>';}).join('')+'</select></label>';
  $('pager').innerHTML=p;
}
function expandHtml(s){
  var h='<div><b>Risk:</b> '+riskChip(s.risk_level)+' <span class="small">'+esc((s.risk_reasons[0]||{}).text||'')+'</span></div>';
  h+='<div class="small" style="margin:4px 0"><b>Usage:</b> '+esc(s.usage_note)+'</div>';
  if(s.consumers.length){
    h+='<table><tr><th>Consumer</th><th>Namespace</th><th>State</th><th>How consumed</th><th>Containers</th><th>Evidence</th></tr>';
    s.consumers.forEach(function(c){h+='<tr><td>'+esc(c.kind)+'/'+esc(c.name)+'</td><td>'+esc(c.namespace)+'</td><td>'+stateTxt(c)+'</td><td>'+esc(c.methods.join(', '))+'</td><td class="small">'+esc(c.containers.join(', ')||'-')+'</td><td>'+evChip(c.confidence)+(c.directness==='indirect'?'<span class="small mut">indirect</span>':'')+'</td></tr>';});
    h+='</table>';
  }else h+='<div class="mut small">No consumers discovered. This is not evidence that the secret is safe to delete.</div>';
  return h+'<div style="margin-top:6px"><button data-open="'+esc(cid(s))+'">Open full detail &amp; dependency tree</button></div>';
}
function stateTxt(c){
  if(!c.is_workload)return '<span class="mut">n/a</span>';
  var t=esc(c.state.replace(/_/g,' '));
  if(c.desired!=null)t+=' ('+(c.ready||0)+'/'+c.desired+' ready)';
  return t;
}
$('tbl').addEventListener('click',function(e){
  var t=e.target,sort=t.getAttribute&&t.getAttribute('data-sort');
  if(sort){if(ST.sort===sort)ST.dir*=-1;else{ST.sort=sort;ST.dir=(sort==='risk'||sort==='count')?-1:1;}render();return;}
  var tog=t.getAttribute&&t.getAttribute('data-tog');
  if(tog){if(ST.open[tog])delete ST.open[tog];else ST.open[tog]=1;render();return;}
  var op=t.getAttribute&&t.getAttribute('data-open');
  if(op)openPanel(op);
});
$('pager').addEventListener('click',function(e){
  var g=e.target.getAttribute&&e.target.getAttribute('data-pg');if(!g)return;
  var pages=Math.max(1,Math.ceil(filtered().length/ST.size));
  ST.page=g==='first'?1:g==='last'?pages:g==='prev'?Math.max(1,ST.page-1):Math.min(pages,ST.page+1);render();
});
$('pager').addEventListener('change',function(e){if(e.target.id==='pgsize'){ST.size=+e.target.value;ST.page=1;render();}});
$('b-reset').onclick=function(){resetF();ST.page=1;buildFilters();render();};

