import{h,clearEl}from'./dom.js?v=bd05f9a1';export function readout(ctx,title,build){const host=h('div',{class:'details-body'});const root=h('details',{class:'details-card bench-readout'},h('summary',null,title),host);let seq=0;root.addEventListener('toggle',async()=>{const id=++seq;clearEl(host);if(!root.open||!root.isConnected)return;if(ctx.api.isReplayMode?.()){host.appendChild(h('p',{class:'hint'},'回放中不读取当前设备配置'));return}
host.appendChild(h('p',{class:'hint'},'正在读取…'));let content;try{content=await build();}
catch{content=h('p',{class:'hint'},'未能读取，收起后可重新展开');}
if(id!==seq||!root.open||!root.isConnected)return;clearEl(host);host.appendChild(content);});return root}
