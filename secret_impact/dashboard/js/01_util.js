/* ---------- util: number formatting, icons, tooltip ---------- */
var NF=new Intl.NumberFormat('en-US');
function num(n){return NF.format(n||0);}
function pct(a,b,d){if(!b)return '0%';return (a*100/b).toFixed(d==null?1:d).replace(/\.0+$/,'')+'%';}
function plural(n,w,pl){return num(n)+' '+(n===1?w:(pl||w+'s'));}
function secs(s){s=Math.round(s||0);if(s<60)return s+'s';var m=Math.floor(s/60);if(m<60)return m+'m '+(s%60)+'s';return Math.floor(m/60)+'h '+(m%60)+'m';}
function P(d){return '<path d="'+d+'"/>';}
var IC={
 key:P('M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4'),
 server:'<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/>'+P('M6 7h.01M6 17h.01'),
 layers:P('M12 2 2 7l10 5 10-5-10-5z M2 17l10 5 10-5 M2 12l10 5 10-5'),
 box:P('M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z M3.27 6.96 12 12.01l8.73-5.05 M12 22.08V12'),
 clock:'<circle cx="12" cy="12" r="10"/>'+P('M12 6v6l4 2'),
 alert:P('M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z M12 9v4 M12 17h.01'),
 shield:P('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'),
 refresh:P('M23 4v6h-6 M1 20v-6h6 M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15'),
 db:'<ellipse cx="12" cy="5" rx="9" ry="3"/>'+P('M21 12c0 1.66-4 3-9 3s-9-1.34-9-3 M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5'),
 link:P('M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71 M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71'),
 eyeoff:P('M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24 M1 1l22 22'),
 help:'<circle cx="12" cy="12" r="10"/>'+P('M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3 M12 17h.01'),
 sun:'<circle cx="12" cy="12" r="5"/>'+P('M12 1v2 M12 21v2 M4.22 4.22l1.42 1.42 M18.36 18.36l1.42 1.42 M1 12h2 M21 12h2 M4.22 19.78l1.42-1.42 M18.36 5.64l1.42-1.42'),
 moon:P('M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z'),
 download:P('M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M7 10l5 5 5-5 M12 15V3'),
 flame:P('M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.07-2.14-.22-4.05 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.15.43-2.29 1-3a2.5 2.5 0 0 0 2.5 2.5z')
};
function icon(n){return '<svg class="i" viewBox="0 0 24 24" aria-hidden="true">'+(IC[n]||'')+'</svg>';}
/* one shared tooltip for anything carrying data-tip (charts, chips) */
(function(){
  var tip=$('tip');
  function at(e){
    var x=e.clientX+14,y=e.clientY+14,w=tip.offsetWidth,h=tip.offsetHeight;
    if(x+w>window.innerWidth-8)x=e.clientX-w-14;
    if(y+h>window.innerHeight-8)y=e.clientY-h-14;
    tip.style.left=Math.max(4,x)+'px';tip.style.top=Math.max(4,y)+'px';
  }
  document.addEventListener('mouseover',function(e){
    var t=e.target.closest&&e.target.closest('[data-tip]');
    if(!t){tip.style.display='none';return;}
    tip.textContent=t.getAttribute('data-tip');tip.style.display='block';at(e);
  });
  document.addEventListener('mousemove',function(e){if(tip.style.display==='block')at(e);});
  document.addEventListener('mouseout',function(e){if(!e.relatedTarget)tip.style.display='none';});
})();
