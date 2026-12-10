/* ---------- generic sortable tables with CSV export (overview, clusters, dangling refs) ---------- */
var TB={};
function tbReg(id,cols,get,opt){
  opt=opt||{};
  TB[id]={cols:cols,get:get,sort:opt.sort||'',dir:opt.dir||1,page:0,size:opt.size||0,file:opt.file||id,empty:opt.empty||'No rows.'};
}
function tbCol(t,v,h,o){o=o||{};return {k:t,t:t,v:v,h:h||function(r){return esc(v(r));},n:!!o.n,ns:!!o.ns};}
function tbRows(id){
  var t=TB[id],r=t.get().slice();
  var c=t.cols.filter(function(x){return x.k===t.sort;})[0];
  if(c&&c.v){
    r.sort(function(a,b){
      var x=c.v(a),y=c.v(b);
      var d=(typeof x==='number'&&typeof y==='number')?x-y:String(x).localeCompare(String(y),undefined,{numeric:true});
      return d*t.dir;
    });
  }
  return r;
}
function tbDraw(id){
  var t=TB[id],el=$('tb-'+id);if(!el)return;
  var rows=tbRows(id),pages=t.size?Math.max(1,Math.ceil(rows.length/t.size)):1;
  if(t.page>=pages)t.page=pages-1;
  var view=t.size?rows.slice(t.page*t.size,t.page*t.size+t.size):rows;
  var h='<div class="tw" style="max-height:'+(t.size?'none':'60vh')+'"><table><thead><tr>';
  t.cols.forEach(function(c){
    var on=t.sort===c.k;
    h+='<th class="'+(c.n?'num ':'')+(c.ns?'nosort':'')+'"'+(c.ns?'':' data-tsort="'+esc(id+':'+c.k)+'" aria-sort="'+(on?(t.dir>0?'ascending':'descending'):'none')+'"')+'>'+esc(c.t)+(on?(t.dir>0?' &#9650;':' &#9660;'):'')+'</th>';
  });
  h+='</tr></thead><tbody>';
  if(!view.length)h+='<tr><td colspan="'+t.cols.length+'" class="mut" style="padding:16px">'+esc(t.empty)+'</td></tr>';
  view.forEach(function(r){
    h+='<tr class="row">';
    t.cols.forEach(function(c){
      var cls=(c.n?'num ':'')+(c.k==='Cluster'?'cl':'');
      h+='<td'+(cls?' class="'+cls.trim()+'"':'')+(c.k==='Cluster'&&c.v?' title="'+esc(c.v(r))+'"':'')+'>'+c.h(r)+'</td>';
    });
    h+='</tr>';
  });
  h+='</tbody></table></div>';
  if(t.size&&rows.length>t.size){
    h+='<div class="pager noprint"><button data-tpg="'+esc(id)+':-1"'+(t.page<=0?' disabled':'')+'>Prev</button><span class="small">Page '+(t.page+1)+' / '+pages+'</span><button data-tpg="'+esc(id)+':1"'+(t.page>=pages-1?' disabled':'')+'>Next</button><span class="small mut">'+num(rows.length)+' rows</span></div>';
  }
  el.innerHTML=h;
  var n=$('tn-'+id);if(n)n.textContent=num(rows.length)+' row'+(rows.length===1?'':'s');
}
function tbCsv(id){
  var t=TB[id],rows=tbRows(id);
  var lines=[t.cols.map(function(c){return csvSafe(c.t);}).join(',')];
  rows.forEach(function(r){lines.push(t.cols.map(function(c){return csvSafe(c.v?c.v(r):'');}).join(','));});
  download(t.file+'.csv',lines.join('\r\n')+'\r\n','text/csv');
}
function tbBox(id,csvBtn){
  return (csvBtn===false?'':'<div class="toolbar noprint" style="margin-bottom:6px"><span class="small mut" id="tn-'+esc(id)+'"></span><span class="sp"></span><button data-tcsv="'+esc(id)+'" title="Download this table as CSV">'+icon('download')+'CSV</button></div>')+'<div id="tb-'+esc(id)+'"></div>';
}
document.addEventListener('click',function(e){
  var t=e.target.closest&&e.target.closest('[data-tsort],[data-tpg],[data-tcsv]');if(!t)return;
  var s=t.getAttribute('data-tsort'),p=t.getAttribute('data-tpg'),c=t.getAttribute('data-tcsv');
  if(s){var a=s.split(':'),id=a[0],k=a.slice(1).join(':'),tb=TB[id];if(!tb)return;if(tb.sort===k)tb.dir*=-1;else{tb.sort=k;tb.dir=1;}tbDraw(id);}
  else if(p){var b=p.split(':');TB[b[0]].page+=(+b[1]);tbDraw(b[0]);}
  else if(c&&TB[c])tbCsv(c);
});
