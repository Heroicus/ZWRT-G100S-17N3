// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 4.0 Offline Real App Icon Sprite Map (Zero External URLs, Pure DOM)

export const cols = 8;
export const rows = 8;
export const tileSize = 64;
export const spriteUrl = './assets/app-icons.webp';

// Ordered specific-first to avoid substring collisions (e.g. 企业微信 before 微信, QQ音乐 before QQ, 百度网盘/百度地图 before 百度)
const RULES = [
  [/企业微信|wecom|wework/i, 1, 4],
  [/百度网盘|baidu.?netdisk/i, 2, 4],
  [/百度地图|baidu.?map/i, 2, 6],
  [/qq\s*音乐|qqmusic/i, 1, 2],
  [/腾讯文档|tencent.?doc|docs\.qq/i, 2, 1],
  [/腾讯视频|tencent.?video/i, 6, 1],
  [/腾讯会议|voov|tencent.?meeting/i, 5, 2],
  [/抖音|douyin|tiktok/i, 0, 0],
  [/微信|wechat|weixin/i, 1, 0],
  [/京东|\bjd\b|jingdong/i, 2, 0],
  [/小米|米家|xiaomi|miui/i, 3, 0],
  [/deepseek/i, 5, 0],
  [/喜马拉雅|ximalaya/i, 6, 0],
  [/拼多多|pinduoduo|\bpdd\b/i, 7, 0],
  [/小红书|xiaohongshu|rednote/i, 0, 1],
  [/豆包|doubao/i, 1, 1],
  [/支付宝|alipay/i, 3, 1],
  [/淘宝|天猫|taobao|tmall/i, 4, 1],
  [/高德|amap|autonavi/i, 5, 1],
  [/(^|[^a-z])qq([^a-z]|$)/i, 7, 1],
  [/爱奇艺|iqiyi/i, 0, 2],
  [/闲鱼|xianyu|goofish/i, 2, 2],
  [/迅雷|xunlei/i, 3, 2],
  [/钉钉|dingtalk/i, 4, 2],
  [/哔哩|bili|b站/i, 6, 2],
  [/夸克|quark/i, 7, 2],
  [/美团|点评|meituan/i, 0, 3],
  [/apple|app\s*store|icloud|苹果/i, 1, 3],
  [/微博|weibo/i, 2, 3],
  [/快手|kuaishou/i, 3, 3],
  [/知乎|zhihu/i, 4, 3],
  [/网易云|cloudmusic/i, 5, 3],
  [/优酷|youku/i, 6, 3],
  [/芒果|mgtv|mangotv/i, 7, 3],
  [/飞书|feishu|lark/i, 0, 4],
  [/阿里云盘|alipan|aliyundrive/i, 3, 4],
  [/携程|ctrip/i, 4, 4],
  [/滴滴|didi/i, 5, 4],
  [/饿了么|eleme|ele\.me/i, 6, 4],
  [/王者荣耀|honor\s*of\s*kings/i, 7, 4],
  [/和平精英|pubg/i, 0, 5],
  [/原神|genshin/i, 1, 5],
  [/英雄联盟|lolm|\blol\b/i, 2, 5],
  [/steam/i, 3, 5],
  [/github/i, 4, 5],
  [/youtube/i, 5, 5],
  [/telegram/i, 6, 5],
  [/chat[\s-]?gpt/i, 7, 5],
  [/wps/i, 0, 6],
  [/剪映|capcut|jianying/i, 1, 6],
  [/今日头条|头条|toutiao/i, 3, 6],
  [/12306/i, 4, 6],
  [/酷狗|kugou/i, 5, 6],
  [/虎牙|huya/i, 6, 6],
  [/斗鱼|douyu/i, 7, 6],
  [/google|gemini|谷歌/i, 0, 7],
  [/claude/i, 1, 7],
  [/discord/i, 2, 7],
  [/spotify/i, 3, 7],
  [/netflix/i, 4, 7],
  [/twitter|x\s*\/\s*twitter|^x$/i, 5, 7],
  [/whatsapp/i, 6, 7],
  [/instagram/i, 7, 7],
  [/百度(?!.*pcdn)|baidu/i, 4, 0],
];

export function matchRealAppIcon(appName) {
  const raw = String(appName || '').trim();
  if (!raw) return null;
  const label = raw.includes('·') ? raw.split('·').pop().trim() : raw;
  if (!label || /加密\s*dns|ntp|种子追踪|bt下载|电驴/i.test(label)) return null;
  for (let i = 0; i < RULES.length; i++) {
    const r = RULES[i];
    if (r[0].test(label)) return { col: r[1], row: r[2] };
  }
  return null;
}
