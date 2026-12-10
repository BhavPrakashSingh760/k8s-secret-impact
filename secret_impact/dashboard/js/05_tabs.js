/* ---------- tabs & theme ---------- */
function showTab(t){
  ['overview','inventory','scan'].forEach(function(x){$('tab-'+x).classList.toggle('hidden',x!==t);});
  Array.prototype.forEach.call(document.querySelectorAll('#tabs button'),function(b){
    var on=b.getAttribute('data-tab')===t;b.classList.toggle('on',on);b.setAttribute('aria-selected',on?'true':'false');});
}
$('tabs').addEventListener('click',function(e){var b=e.target.closest&&e.target.closest('[data-tab]');if(b)showTab(b.getAttribute('data-tab'));});
function curTheme(){return document.documentElement.getAttribute('data-theme')==='dark'?'dark':'light';}
function setTheme(t,save){
  document.documentElement.setAttribute('data-theme',t);
  $('b-theme').innerHTML=icon(t==='dark'?'sun':'moon')+(t==='dark'?'Light mode':'Dark mode');
  if(save){try{localStorage.setItem('dash-theme',t);}catch(e){}}
}
(function(){
  var t=null;try{t=localStorage.getItem('dash-theme');}catch(e){}
  if(t!=='dark'&&t!=='light')t='dark';
  setTheme(t,false);
})();
$('b-theme').onclick=function(){setTheme(curTheme()==='dark'?'light':'dark',true);};
