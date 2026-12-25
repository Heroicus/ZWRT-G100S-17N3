// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.0 Pure-Vector App Identity Registry (Zero Raster Sprites, Infinite DPI)

// <= 7 minimal single-path vector silhouettes (viewBox="0 0 24 24", 1.65px stroke)
export const APP_GLYPHS = {
  wechat: 'M9.5 6.5c-3 0-5.5 2-5.5 4.4 0 1.3.8 2.5 2 3.3l-.5 1.8 1.9-.9c.7.2 1.4.3 2.1.3m5-4.4c-2.6 0-4.7 1.6-4.7 3.7s2.1 3.7 4.7 3.7c.6 0 1.2-.1 1.7-.3l1.6.8-.4-1.5c1-.7 1.6-1.7 1.6-2.7 0-2.1-2.1-3.7-4.5-3.7Z',
  github: 'M7 6a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm10 1a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM7 14a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM7 10v4m10-3c0 3-3 3-10 3',
  telegram: 'M20 5 3.5 11.5l5.5 2.2L17 8l-6 7v4l2.8-2.6 3.7 2.1Z',
  youtube: 'M3.5 8.5Q3.5 6 6 6h12q2.5 0 2.5 2.5v7Q20.5 18 18 18H6q-2.5 0-2.5-2.5ZM10 9.5l5.5 2.5-5.5 2.5Z',
  discord: 'M8.5 7.5a12 12 0 0 1 7 0L17 6.5c1.8 1.6 3 4.5 3 8.5-1.5 1.3-3.2 2-4.5 2l-1-1.6m-5 0-1 1.6c-1.3 0-3-.7-4.5-2 0-4 1.2-6.9 3-8.5Zm1 5.5h.01m5 0h.01',
  steam: 'M15.5 8.5a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM9 15a2.2 2.2 0 1 0 0 4.4A2.2 2.2 0 0 0 9 15Zm-5-1.5 3.5 1.7m3.2.8 3.2-2.8',
  apple: 'M12 7c1.6-1.4 3.5-1.4 4.8-.2 1.6 1.5 1.7 4.4.4 7.4-.9 2-2 3.3-3.2 3.3-.8 0-1.3-.4-2-.4s-1.2.4-2 .4c-1.2 0-2.3-1.3-3.2-3.3C5.5 11.2 5.6 8.3 7.2 6.8 8.5 5.6 10.4 5.6 12 7Zm0-3c.6 1.2 1.8 1.6 2.6 1.5',
};

// Ordered specific-first to avoid substring collisions: [regex, monogram, accentHex, optionalGlyph]
const RULES = [
  [/企业微信|wecom|wework/i, '企', '#2563EB'],
  [/百度贴吧|贴吧|tieba/i, '吧', '#2563EB'],
  [/百度网盘|baidu.?netdisk/i, '盘', '#0EA5E9'],
  [/百度地图|baidu.?map/i, '图', '#2563EB'],
  [/qq\s*音乐|qqmusic/i, '乐', '#10B981'],
  [/汽水音乐|qishui|luna\.douyin/i, '汽', '#10B981'],
  [/腾讯元宝|元宝|yuanbao/i, '元', '#2563EB'],
  [/腾讯文档|tencent.?doc|docs\.qq/i, '文', '#2563EB'],
  [/腾讯视频|tencent.?video/i, '视', '#F97316'],
  [/腾讯会议|voov|tencent.?meeting/i, '会', '#2563EB'],
  [/抖音|douyin|tiktok/i, '抖', '#F43F5E'],
  [/微信|wechat|weixin/i, '微', '#10B981', 'wechat'],
  [/京东|\bjd\b|jingdong/i, '京', '#E11D48'],
  [/小米|米家|xiaomi|miui/i, 'MI', '#F97316'],
  [/deepseek/i, 'DS', '#4F6BFF'],
  [/\bkimi\b|moonshot/i, 'KM', '#6366F1'],
  [/通义千问|通义|qianwen|tongyi/i, '问', '#6366F1'],
  [/喜马拉雅|ximalaya/i, '喜', '#EA580C'],
  [/拼多多|pinduoduo|\bpdd\b/i, '拼', '#DC2626'],
  [/小红书|xiaohongshu|rednote/i, '红', '#FF2442'],
  [/豆包|doubao/i, '豆', '#3B82F6'],
  [/支付宝|alipay/i, '支', '#1677FF'],
  [/淘宝|天猫|taobao|tmall/i, '淘', '#FF5000'],
  [/得物|dewu|poizon/i, '物', '#06B6D4'],
  [/boss直聘|zhipin/i, '聘', '#06B6D4'],
  [/懂车帝|dongchedi/i, '车', '#F59E0B'],
  [/高德|amap|autonavi/i, '高', '#2563EB'],
  [/(^|[^a-z])qq([^a-z]|$)/i, 'QQ', '#0EA5E9'],
  [/爱奇艺|iqiyi/i, '奇', '#10B981'],
  [/闲鱼|xianyu|goofish/i, '鱼', '#F59E0B'],
  [/迅雷|xunlei/i, '迅', '#0284C7'],
  [/钉钉|dingtalk/i, '钉', '#007FFF'],
  [/哔哩|bili|b站/i, 'B', '#FB7299'],
  [/夸克|quark/i, '夸', '#6366F1'],
  [/美团|点评|meituan/i, '美', '#F59E0B'],
  [/apple|app\s*store|icloud|苹果/i, 'AP', '#64748B', 'apple'],
  [/微博|weibo/i, '微', '#E11D48'],
  [/快手|kuaishou/i, '快', '#F97316'],
  [/知乎|zhihu/i, '知', '#2563EB'],
  [/网易云|cloudmusic/i, '云', '#E11D48'],
  [/优酷|youku/i, '优', '#0EA5E9'],
  [/芒果|mgtv|mangotv/i, '芒', '#F97316'],
  [/飞书|feishu|lark/i, '飞', '#06B6D4'],
  [/阿里云盘|alipan|aliyundrive/i, '盘', '#6366F1'],
  [/携程|ctrip/i, '携', '#2563EB'],
  [/滴滴|didi/i, '滴', '#F97316'],
  [/饿了么|eleme|ele\.me/i, '饿', '#0097FF'],
  [/王者荣耀|honor\s*of\s*kings/i, '王', '#D97706'],
  [/和平精英|pubg/i, '平', '#D97706'],
  [/原神|genshin/i, '原', '#6366F1'],
  [/英雄联盟|lolm|\blol\b/i, 'LO', '#0EA5E9'],
  [/steam/i, 'ST', '#3B82F6', 'steam'],
  [/github/i, 'GH', '#64748B', 'github'],
  [/youtube/i, 'YT', '#EF4444', 'youtube'],
  [/telegram/i, 'TG', '#0EA5E9', 'telegram'],
  [/chat[\s-]?gpt/i, 'GP', '#10A37F'],
  [/wps/i, 'W', '#E11D48'],
  [/剪映|capcut|jianying/i, '剪', '#64748B'],
  [/今日头条|头条|toutiao/i, '头', '#EF4444'],
  [/12306/i, '铁', '#2563EB'],
  [/酷安|coolapk/i, '酷', '#10B981'],
  [/酷狗|kugou/i, '酷', '#0284C7'],
  [/虎牙|huya/i, '虎', '#F59E0B'],
  [/斗鱼|douyu/i, '鱼', '#F97316'],
  [/google|gemini|谷歌/i, 'G', '#3B82F6'],
  [/claude/i, 'CL', '#D97706'],
  [/discord/i, 'DC', '#6366F1', 'discord'],
  [/spotify/i, 'SP', '#10B981'],
  [/netflix/i, 'N', '#E11D48'],
  [/twitter|x\s*\/\s*twitter|^x$/i, 'X', '#64748B'],
  [/whatsapp/i, 'WA', '#10B981'],
  [/instagram/i, 'IG', '#EC4899'],
  [/百度(?!.*pcdn)|baidu/i, '度', '#2563EB'],
];

export function matchAppIdentity(appName) {
  const raw = String(appName || '').trim();
  if (!raw) return null;
  const label = raw.includes('·') ? raw.split('·').pop().trim() : raw;
  if (!label || /加密\s*dns|ntp|种子追踪|bt下载|电驴/i.test(label)) return null;
  for (let i = 0; i < RULES.length; i++) {
    const r = RULES[i];
    if (r[0].test(label)) return { code: r[1], accent: r[2], glyph: r[3] || '' };
  }
  return null;
}

export const matchRealAppIcon = matchAppIdentity;
