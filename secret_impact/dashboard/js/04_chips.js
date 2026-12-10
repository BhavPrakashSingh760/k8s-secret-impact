/* ---------- chips ---------- */
function riskChip(l){return '<span class="chip r-'+esc(l)+'">'+esc(l)+'</span>';}
function syncChip(v){var c=v==='Synced'?'c-ok':(v==='Error'||v==='Missing secret')?'c-bad':v==='Unknown'?'c-warn':'c-na';return '<span class="chip '+c+'">'+esc(v)+'</span>';}
function usageChip(v){var c=v==='Used'?'c-ok':v==='Unused'?'c-warn':'c-na';return '<span class="chip '+c+'">'+esc(v)+'</span>';}
function evChip(e){return '<span class="ev ev-'+esc(e)+'">'+esc(e)+'</span>';}
function date(ts){return ts?esc(ts.replace('T',' ').replace('Z',' UTC')):'<span class="mut">n/a</span>';}

