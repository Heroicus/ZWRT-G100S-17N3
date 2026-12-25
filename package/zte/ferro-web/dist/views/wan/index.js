const SUB_ALIAS={ipv6:'interfaces',usb:'multiwan'};export async function renderView(ctx,subRoute){const active=SUB_ALIAS[subRoute]||subRoute;if(active==='multiwan'){const{renderMultiwanTab}=await import('./multiwan.js?v=b0194b9b');return renderMultiwanTab(ctx,subRoute);}
if(active==='interfaces'){const{renderInterfacesTab}=await import('./interfaces.js?v=b0194b9b');return renderInterfacesTab(ctx,subRoute);}
if(active==='iptv'){const{renderIptvTab}=await import('./iptv.js?v=b0194b9b');return renderIptvTab(ctx);}
const{renderPonTab}=await import('./pon.js?v=b0194b9b');return renderPonTab(ctx);}
