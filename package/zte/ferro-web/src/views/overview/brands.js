// Apple CN App Store artworkUrl60. Keep exact aliases: QQ Music is not QQ.
const icons = new Map();
const nameKey = value => value.normalize('NFKC').toLowerCase().replace(/\s+/g, '');
for (const [file, ...aliases] of [
  ['quarkdrive.4761b23a.jpg', '夸克网盘', 'Quark Drive', 'Quark Cloud Drive', 'Quark Pan', 'com.quark.clouddrive', '夸克网盘-Live图无损，极速无广'],
  ['deepseek.ad987184.jpg', 'DeepSeek', 'DeepSeek AI', '深度求索', 'DeepSeek（深度求索）', 'com.deepseek.chat', 'DeepSeek - AI 智能助手'],
  ['doubao.87a47a6e.jpg', '豆包', 'doubao'],
  ['wechat.9a89741d.jpg', '微信', 'wechat', 'weixin'],
  ['douyin.dd351a91.jpg', '抖音', '抖音短视频', 'douyin'],
  ['tencentdocs.c66e1359.jpg', '腾讯文档', 'tencent docs'],
  ['qq.a74dff5d.jpg', 'qq', '腾讯qq', '手机qq'],
  ['xhs.9cff8b97.jpg', '小红书', 'xiaohongshu', 'rednote'],
  ['bilibili.deb6468f.jpg', '哔哩哔哩', '哔哩哔哩动画', 'b站', 'bilibili'],
  ['alipay.16c88fcf.jpg', '支付宝', 'alipay'],
  ['taobao.36456c5c.jpg', '淘宝', '手机淘宝', 'taobao'],
  ['kuaishou.0e947d22.jpg', '快手', 'kuaishou'],
  ['tencentvideo.f6497d8c.jpg', '腾讯视频', 'tencent video'],
]) {
  const src = new URL('./brands/' + file, import.meta.url).href;
  for (const alias of aliases) icons.set(nameKey(alias), src);
}

export function renderOverviewAppIcon(name, catId, size = 30) {
  const label = String(name || '').trim();
  const src = icons.get(nameKey(label));
  function initials() {
    const text = document.createElement('span');
    text.className = 'ov-brand-text';
    text.style.width = text.style.height = size + 'px';
    text.style.fontSize = Math.round(size * .48) + 'px';
    text.setAttribute('aria-hidden', 'true');
    text.textContent = Array.from(label)[0] || '?';
    return text;
  }
  if (!src) return initials();
  const img = document.createElement('img');
  img.className = 'ov-brand-image';
  img.alt = '';
  img.style.borderRadius = '22%';
  img.width = img.height = size;
  img.addEventListener('error', () => img.replaceWith(initials()), { once: true });
  img.src = src;
  return img;
}
