/* ---------- charts (inline SVG / CSS, tooltips via data-tip, click-through via data-f) ---------- */
function fAttr(f){return f?' data-f="'+esc(JSON.stringify(f))+'"':'';}
function donut(segs,size,centerTop,centerSub){
  var tot=0;segs.forEach(function(s){tot+=s.v;});
  var R=size/2-14,C=2*Math.PI*R,off=0,h='<svg viewBox="0 0 '+size+' '+size+'" width="'+size+'" height="'+size+'" role="img" aria-label="'+esc(centerSub)+'"><circle cx="'+size/2+'" cy="'+size/2+'" r="'+R+'" fill="none" stroke="var(--track)" stroke-width="22"/>';
  if(tot>0)segs.forEach(function(s){
    if(!s.v)return;
    var len=C*s.v/tot;
    h+='<circle cx="'+size/2+'" cy="'+size/2+'" r="'+R+'" fill="none" stroke="'+s.c+'" stroke-width="22" stroke-dasharray="'+len.toFixed(2)+' '+(C-len).toFixed(2)+'" stroke-dashoffset="'+(-off).toFixed(2)+'" transform="rotate(-90 '+size/2+' '+size/2+')" style="cursor:pointer" data-tip="'+esc(s.l+': '+num(s.v)+' ('+pct(s.v,tot)+')')+'"'+fAttr(s.f)+'/>';
    off+=len;
  });
  h+='<text x="50%" y="48%" text-anchor="middle" style="font-size:'+Math.round(size/6)+'px;font-weight:700;fill:var(--tx)">'+esc(centerTop)+'</text><text x="50%" y="48%" dy="'+Math.round(size/9)+'" text-anchor="middle" style="font-size:11px;fill:var(--mut)">'+esc(centerSub)+'</text></svg>';
  return h;
}
function donutBlock(segs,centerTop,centerSub,size){
  var tot=0;segs.forEach(function(s){tot+=s.v;});
  var h='<div class="chartrow">'+donut(segs,size||190,centerTop,centerSub)+'<div class="legend-list">';
  segs.forEach(function(s){h+='<div class="lg"'+fAttr(s.f)+' data-tip="'+esc(s.l+': '+num(s.v)+' ('+pct(s.v,tot)+')'+(s.f?' - click to filter':''))+'"><i style="background:'+s.c+'"></i>'+esc(s.l)+'<span class="pc">'+pct(s.v,tot)+'</span><b>'+num(s.v)+'</b></div>';});
  return h+'</div></div>';
}
/* horizontal bars; rows: {l,v,f,tip,segs:[{v,c}]} */
function hbars(rows,max,fmt){
  var m=max||0;rows.forEach(function(r){if(r.v>m)m=r.v;});m=m||1;
  var h='';
  rows.forEach(function(r){
    var inner='';
    if(r.segs)r.segs.forEach(function(s){if(s.v)inner+='<i style="width:'+(s.v*100/m)+'%;background:'+s.c+'" data-tip="'+esc(s.l+': '+num(s.v))+'"></i>';});
    else inner='<i style="width:'+(r.v*100/m)+'%;background:'+(r.c||'var(--acc)')+'"></i>';
    h+='<div class="hb"'+fAttr(r.f)+' data-tip="'+esc(r.tip||(r.l+': '+num(r.v)))+(r.f?' - click to filter':'')+'"><span class="t">'+esc(r.l)+'</span><span class="tr">'+inner+'</span><span class="v">'+(fmt?fmt(r.v):num(r.v))+'</span></div>';
  });
  return h||'<div class="mut small">No data.</div>';
}
function stackBar(segs){
  var tot=0;segs.forEach(function(s){tot+=s.v;});
  var h='<div class="stack">';
  segs.forEach(function(s){if(s.v)h+='<i style="width:'+(s.v*100/tot)+'%;background:'+s.c+'"'+fAttr(s.f)+' data-tip="'+esc(s.l+': '+num(s.v)+' ('+pct(s.v,tot)+')')+'"></i>';});
  return h+'</div>';
}
function vbars(rows){
  var m=1;rows.forEach(function(r){if(r.v>m)m=r.v;});
  var h='<div class="vbars">';
  rows.forEach(function(r){h+='<div class="vb"'+fAttr(r.f)+' data-tip="'+esc(r.tip||(r.l+': '+num(r.v)))+'"><b>'+num(r.v)+'</b><i style="height:'+Math.max(2,r.v*100/m*0.95)+'%"></i><span>'+esc(r.l)+'</span></div>';});
  return h+'</div>';
}
function ring(value,total,label,color){
  var size=84,R=34,C=2*Math.PI*R,p=total?value/total:0;
  return '<svg viewBox="0 0 84 84" width="84" height="84" role="img" aria-label="'+esc(label)+'"><circle cx="42" cy="42" r="'+R+'" fill="none" stroke="var(--track)" stroke-width="9"/><circle cx="42" cy="42" r="'+R+'" fill="none" stroke="'+color+'" stroke-width="9" stroke-linecap="round" stroke-dasharray="'+(C*p).toFixed(2)+' '+C.toFixed(2)+'" transform="rotate(-90 42 42)"/><text x="42" y="47" text-anchor="middle" style="font-size:16px;font-weight:700;fill:var(--tx)">'+Math.round(p*100)+'%</text></svg>';
}
