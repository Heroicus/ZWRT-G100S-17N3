const SUB_ALIAS={ipv6:'interfaces',usb:'multiwan'};export async function renderView(ctx,subRoute){const active=SUB_ALIAS[subRoute]||subRoute;if(active==='multiwan'){const{renderMultiwanTab}=await import('./multiwan.js?v=fc845777');return renderMultiwanTab(ctx,subRoute);}
if(active==='interfaces'){const{renderInterfacesTab}=await import('./interfaces.js?v=fc845777');return renderInterfacesTab(ctx,subRoute);}
if(active==='iptv'){const{renderIptvTab}=await import('./iptv.js?v=fc845777');return renderIptvTab(ctx);}
const{renderPonTab}=await import('./pon.js?v=fc845777');return renderPonTab(ctx);}
