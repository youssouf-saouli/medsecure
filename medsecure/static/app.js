document.querySelectorAll('[data-reveal]').forEach(function(b){b.addEventListener('click',function(){
 var f=document.getElementById(b.getAttribute('aria-controls')),m=f.previousElementSibling,o=b.getAttribute('aria-expanded')==='true';
 f.hidden=o;m.hidden=!o;b.setAttribute('aria-expanded',String(!o));b.textContent=o?b.dataset.show:b.dataset.hide;});});
document.querySelectorAll('.role').forEach(function(b){b.addEventListener('click',function(){
 document.getElementById('username').value=b.dataset.u;document.getElementById('password').value=b.dataset.p;
 document.querySelectorAll('.role').forEach(function(x){x.setAttribute('aria-pressed',String(x===b));});
 document.getElementById('password').focus();});});
