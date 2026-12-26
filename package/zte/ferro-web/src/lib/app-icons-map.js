// SPDX-License-Identifier: GPL-2.0-only
// FerroOS 6.1.0 Pure-Vector Brand & Plugin Identity Registry (Zero Text-Block Placeholders, Infinite DPI)

// Legacy single-path silhouettes preserved for external callers (viewBox="0 0 24 24")
export const APP_GLYPHS = {
  wechat: 'M9.5 6.5c-3 0-5.5 2-5.5 4.4 0 1.3.8 2.5 2 3.3l-.5 1.8 1.9-.9c.7.2 1.4.3 2.1.3m5-4.4c-2.6 0-4.7 1.6-4.7 3.7s2.1 3.7 4.7 3.7c.6 0 1.2-.1 1.7-.3l1.6.8-.4-1.5c1-.7 1.6-1.7 1.6-2.7 0-2.1-2.1-3.7-4.5-3.7Z',
  github: 'M7 6a2 2 0 1 0 0 4 2 2 0 0 0 0-4Zm10 1a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM7 14a2 2 0 1 0 0 4 2 2 0 0 0 0-4ZM7 10v4m10-3c0 3-3 3-10 3',
  telegram: 'M20 5 3.5 11.5l5.5 2.2L17 8l-6 7v4l2.8-2.6 3.7 2.1Z',
  youtube: 'M3.5 8.5Q3.5 6 6 6h12q2.5 0 2.5 2.5v7Q20.5 18 18 18H6q-2.5 0-2.5-2.5ZM10 9.5l5.5 2.5-5.5 2.5Z',
  discord: 'M8.5 7.5a12 12 0 0 1 7 0L17 6.5c1.8 1.6 3 4.5 3 8.5-1.5 1.3-3.2 2-4.5 2l-1-1.6m-5 0-1 1.6c-1.3 0-3-.7-4.5-2 0-4 1.2-6.9 3-8.5Zm1 5.5h.01m5 0h.01',
  steam: 'M15.5 8.5a3 3 0 1 0 0 6 3 3 0 0 0 0-6ZM9 15a2.2 2.2 0 1 0 0 4.4A2.2 2.2 0 0 0 9 15Zm-5-1.5 3.5 1.7m3.2.8 3.2-2.8',
  apple: 'M12 7c1.6-1.4 3.5-1.4 4.8-.2 1.6 1.5 1.7 4.4.4 7.4-.9 2-2 3.3-3.2 3.3-.8 0-1.3-.4-2-.4s-1.2.4-2 .4c-1.2 0-2.3-1.3-3.2-3.3C5.5 11.2 5.6 8.3 7.2 6.8 8.5 5.6 10.4 5.6 12 7Zm0-3c.6 1.2 1.8 1.6 2.6 1.5',
};

// High-recognition multi-layer vector icon recipes (viewBox="0 0 24 24", iOS 27 squircle + top glass sheen)
// Each entry: { bg, bg2?, sheen?, shapes: [ [tag, attrs], ... ] }
export const BRAND_ICON_SPECS = {
  wechat: {
    bg: '#07C160',
    shapes: [
      ['ellipse', { cx: 9.6, cy: 10.2, rx: 5.2, ry: 4.2, fill: '#FFFFFF' }],
      ['path', { d: 'M6.2 13.4 5.2 15.6l2.4-1.1Z', fill: '#FFFFFF' }],
      ['circle', { cx: 7.8, cy: 9.6, r: 0.72, fill: '#07C160' }],
      ['circle', { cx: 11.2, cy: 9.6, r: 0.72, fill: '#07C160' }],
      ['ellipse', { cx: 15, cy: 13.8, rx: 4.3, ry: 3.5, fill: '#E8FFF1', stroke: '#07C160', 'stroke-width': 0.9 }],
      ['circle', { cx: 13.6, cy: 13.4, r: 0.62, fill: '#07C160' }],
      ['circle', { cx: 16.3, cy: 13.4, r: 0.62, fill: '#07C160' }],
    ],
  },
  wecom: {
    bg: '#2563EB',
    shapes: [
      ['ellipse', { cx: 9.8, cy: 10.4, rx: 5, ry: 4, fill: '#FFFFFF' }],
      ['circle', { cx: 8.2, cy: 9.9, r: 0.7, fill: '#2563EB' }],
      ['circle', { cx: 11.3, cy: 9.9, r: 0.7, fill: '#2563EB' }],
      ['ellipse', { cx: 15.1, cy: 14, rx: 4.1, ry: 3.3, fill: '#93C5FD', stroke: '#2563EB', 'stroke-width': 0.85 }],
      ['path', { d: 'M13.6 14l1.1 1.1 2.1-2.1', stroke: '#1E3A8A', 'stroke-width': 1.25, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  douyin: {
    bg: '#13111C',
    sheen: 0.12,
    shapes: [
      ['path', { d: 'M13.6 5.8v8.4a2.9 2.9 0 1 1-2.3-2.84', stroke: '#25F4EE', 'stroke-width': 2.1, 'stroke-linecap': 'round' }],
      ['path', { d: 'M14.2 6.2c.6 1.8 2 2.9 3.8 3.1', stroke: '#FE2C55', 'stroke-width': 2.1, 'stroke-linecap': 'round' }],
      ['path', { d: 'M13.9 6v8.2a2.8 2.8 0 1 1-2.2-2.7', stroke: '#FFFFFF', 'stroke-width': 1.45, 'stroke-linecap': 'round' }],
    ],
  },
  xiaohongshu: {
    bg: '#FF2442',
    shapes: [
      ['path', { d: 'M5.5 7.6c2.2-.5 4.5-.2 6.5.9 2-1.1 4.3-1.4 6.5-.9v9.1c-2.2-.5-4.5-.2-6.5.9-2-1.1-4.3-1.4-6.5-.9V7.6Z', fill: '#FFFFFF' }],
      ['path', { d: 'M12 8.5v9.1', stroke: '#FF2442', 'stroke-width': 1.3, 'stroke-linecap': 'round' }],
      ['path', { d: 'M7.5 10.8h2.6M7.5 13.2h2.6M13.9 10.8h2.6M13.9 13.2h2.6', stroke: '#FF2442', 'stroke-width': 1.2, 'stroke-linecap': 'round' }],
    ],
  },
  bilibili: {
    bg: '#FB7299',
    shapes: [
      ['path', { d: 'M8.5 5.2L10.6 7.5M15.5 5.2L13.4 7.5', stroke: '#FFFFFF', 'stroke-width': 1.7, 'stroke-linecap': 'round' }],
      ['rect', { x: 5, y: 7.5, width: 14, height: 10.5, rx: 3, fill: '#FFFFFF' }],
      ['path', { d: 'M8.4 11.6l1.8 1.2M15.6 11.6l-1.8 1.2', stroke: '#FB7299', 'stroke-width': 1.7, 'stroke-linecap': 'round' }],
    ],
  },
  pinduoduo: {
    bg: '#E02E24',
    shapes: [
      ['rect', { x: 6, y: 8.8, width: 12, height: 9.6, rx: 2.4, fill: '#FFFFFF' }],
      ['path', { d: 'M9.2 8.8V7.3a2.8 2.8 0 0 1 5.6 0v1.5', stroke: '#FFFFFF', 'stroke-width': 1.8, 'stroke-linecap': 'round' }],
      ['circle', { cx: 9.8, cy: 12.2, r: 1, fill: '#E02E24' }],
      ['circle', { cx: 14.2, cy: 12.2, r: 1, fill: '#E02E24' }],
      ['path', { d: 'M9.8 15c1.3 1.1 3.1 1.1 4.4 0', stroke: '#E02E24', 'stroke-width': 1.4, 'stroke-linecap': 'round' }],
    ],
  },
  taobao: {
    bg: '#FF5000',
    shapes: [
      ['path', { d: 'M6.2 8.5h11.6l-1 9.5a2 2 0 0 1-2 1.8H9.2a2 2 0 0 1-2-1.8l-1-9.5Z', fill: '#FFFFFF' }],
      ['path', { d: 'M9.4 8.5V7.1a2.6 2.6 0 0 1 5.2 0v1.4', stroke: '#FFFFFF', 'stroke-width': 1.7, 'stroke-linecap': 'round' }],
      ['path', { d: 'M9.2 12.6c1.6 1.8 4 1.8 5.6 0', stroke: '#FF5000', 'stroke-width': 1.7, 'stroke-linecap': 'round' }],
    ],
  },
  jd: {
    bg: '#E11D48',
    shapes: [
      ['path', { d: 'M7 8.5c0-1.6 1.4-2.8 3.2-2.8h3.6c1.8 0 3.2 1.2 3.2 2.8l1.3 1.8c.5.7.1 1.7-.8 1.7H6.5c-.9 0-1.3-1-.8-1.7L7 8.5Z', fill: '#FFFFFF' }],
      ['rect', { x: 6.8, y: 11.2, width: 10.4, height: 6.6, rx: 3.2, fill: '#FFFFFF' }],
      ['circle', { cx: 9.8, cy: 13.8, r: 0.95, fill: '#E11D48' }],
      ['circle', { cx: 14.2, cy: 13.8, r: 0.95, fill: '#E11D48' }],
      ['path', { d: 'M10.2 16c1 .8 2.6.8 3.6 0', stroke: '#E11D48', 'stroke-width': 1.35, 'stroke-linecap': 'round' }],
    ],
  },
  alipay: {
    bg: '#1677FF',
    shapes: [
      ['path', { d: 'M6.5 8.2h11M12 5.6v5.2M7.6 11h8.2c-.7 2.8-2.6 5.1-8.6 6.8', stroke: '#FFFFFF', 'stroke-width': 1.9, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
      ['path', { d: 'M8.2 13.2c2.8.8 6.2 2.4 9.6 4.1', stroke: '#FFFFFF', 'stroke-width': 2, 'stroke-linecap': 'round' }],
    ],
  },
  meituan: {
    bg: '#FFB000',
    shapes: [
      ['path', { d: 'M8.4 8.5 7.4 5.5c-.2-.6.5-1 1-.6l2.1 1.9h3l2.1-1.9c.5-.4 1.2 0 1 .6l-1 3', fill: '#1F2937' }],
      ['rect', { x: 6.2, y: 8.2, width: 11.6, height: 9.8, rx: 4.8, fill: '#1F2937' }],
      ['circle', { cx: 9.8, cy: 12.6, r: 1.05, fill: '#FFB000' }],
      ['circle', { cx: 14.2, cy: 12.6, r: 1.05, fill: '#FFB000' }],
      ['path', { d: 'M10.3 15.2c1 .8 2.4.8 3.4 0', stroke: '#FFB000', 'stroke-width': 1.4, 'stroke-linecap': 'round' }],
    ],
  },
  eleme: {
    bg: '#0097FF',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 6.2, stroke: '#FFFFFF', 'stroke-width': 2 }],
      ['path', { d: 'M8.8 12.3h6.4c0-2-1.4-3.3-3.2-3.3s-3.2 1.4-3.2 3.3c0 1.9 1.4 3.2 3.4 3.2 1.2 0 2.1-.4 2.8-1.1', stroke: '#FFFFFF', 'stroke-width': 1.75, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  kuaishou: {
    bg: '#FF5000',
    shapes: [
      ['circle', { cx: 9.2, cy: 7.4, r: 2.1, fill: '#FFFFFF' }],
      ['circle', { cx: 14.6, cy: 7.4, r: 2.1, fill: '#FFFFFF' }],
      ['rect', { x: 5.8, y: 9.6, width: 10.6, height: 8.2, rx: 2.6, fill: '#FFFFFF' }],
      ['path', { d: 'M16.4 12.2l2.6-1.6v6.2l-2.6-1.6v-3Z', fill: '#FFFFFF' }],
      ['circle', { cx: 11.1, cy: 13.7, r: 1.7, fill: '#FF5000' }],
    ],
  },
  qq: {
    bg: '#0EA5E9',
    shapes: [
      ['ellipse', { cx: 12, cy: 10.5, rx: 4.5, ry: 4.8, fill: '#FFFFFF' }],
      ['ellipse', { cx: 12, cy: 14.8, rx: 4.8, ry: 4.1, fill: '#FFFFFF' }],
      ['circle', { cx: 10.4, cy: 9.5, r: 0.75, fill: '#0F172A' }],
      ['circle', { cx: 13.6, cy: 9.5, r: 0.75, fill: '#0F172A' }],
      ['ellipse', { cx: 12, cy: 11.2, rx: 1.7, ry: 0.85, fill: '#F59E0B' }],
      ['path', { d: 'M7.5 12.7h9v1.7h-4.8l-.9 2.3h-1.6l.6-2.3H7.5v-1.7Z', fill: '#EF4444' }],
    ],
  },
  cloudmusic: {
    bg: '#E11D48',
    shapes: [
      ['circle', { cx: 12, cy: 12.2, r: 6.4, stroke: '#FFFFFF', 'stroke-width': 1.85 }],
      ['path', { d: 'M14.2 8.2v5.2a2.3 2.3 0 1 1-1.6-2.2l3.2-1', stroke: '#FFFFFF', 'stroke-width': 1.75, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  qqmusic: {
    bg: '#10B981',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 6.5, fill: '#FFFFFF', 'fill-opacity': 0.2 }],
      ['path', { d: 'M10 15.2V8.4l6-1.4v6.8', stroke: '#FFFFFF', 'stroke-width': 1.85, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
      ['circle', { cx: 8.6, cy: 15.4, r: 1.8, fill: '#FDE047' }],
      ['circle', { cx: 14.6, cy: 14, r: 1.8, fill: '#FFFFFF' }],
    ],
  },
  qishui: {
    bg: '#06B6D4',
    shapes: [
      ['path', { d: 'M13.2 6.8v7.6a2.4 2.4 0 1 1-1.8-2.32', stroke: '#FFFFFF', 'stroke-width': 1.95, 'stroke-linecap': 'round' }],
      ['path', { d: 'M13.2 6.8c1.4.4 2.6 1.3 3.2 2.5', stroke: '#FFFFFF', 'stroke-width': 1.95, 'stroke-linecap': 'round' }],
      ['circle', { cx: 7.5, cy: 9.2, r: 1.3, fill: '#A5F3FC' }],
      ['circle', { cx: 8.8, cy: 6.5, r: 0.85, fill: '#FFFFFF' }],
    ],
  },
  feishu: {
    bg: '#F8FAFC',
    sheen: 0.4,
    shapes: [
      ['path', { d: 'M5.2 9.2 13.5 5.8l-1.9 6.6-6.4-3.2Z', fill: '#00D6B9' }],
      ['path', { d: 'M7.4 12.2l11.4-3.4-5.4 9.6-6-6.2Z', fill: '#3370FF' }],
      ['path', { d: 'M11.6 12.4l7.2-3.6-3.1 4.8-4.1-1.2Z', fill: '#1D4ED8' }],
    ],
  },
  dingtalk: {
    bg: '#007FFF',
    shapes: [
      ['path', { d: 'M7.2 6.2 17.5 9.8l-5.2 2.6 3.5 1.4-5.6 4.6 1.3-4.3-3.3-1.2 2.2-2.7-3.2-4Z', fill: '#FFFFFF' }],
    ],
  },
  baidunetdisk: {
    bg: '#06A7FF',
    shapes: [
      ['circle', { cx: 12, cy: 9.1, r: 2.7, stroke: '#FFFFFF', 'stroke-width': 1.9 }],
      ['circle', { cx: 9.2, cy: 14.3, r: 2.7, stroke: '#FFFFFF', 'stroke-width': 1.9 }],
      ['circle', { cx: 14.8, cy: 14.3, r: 2.7, stroke: '#FFFFFF', 'stroke-width': 1.9 }],
    ],
  },
  alipan: {
    bg: '#6366F1',
    shapes: [
      ['path', { d: 'M8 16.5h8.2a3.1 3.1 0 0 0 .3-6.2A4.6 4.6 0 0 0 7.6 9a3.4 3.4 0 0 0 .4 7.5Z', fill: '#FFFFFF' }],
      ['path', { d: 'M9.5 13.4h5', stroke: '#6366F1', 'stroke-width': 1.6, 'stroke-linecap': 'round' }],
    ],
  },
  baidu: {
    bg: '#2932E1',
    shapes: [
      ['circle', { cx: 7.4, cy: 10.2, r: 1.45, fill: '#FFFFFF' }],
      ['circle', { cx: 10.1, cy: 7.6, r: 1.45, fill: '#FFFFFF' }],
      ['circle', { cx: 13.9, cy: 7.6, r: 1.45, fill: '#FFFFFF' }],
      ['circle', { cx: 16.6, cy: 10.2, r: 1.45, fill: '#FFFFFF' }],
      ['path', { d: 'M8.5 14.8c0-2 1.6-3.3 3.5-3.3s3.5 1.3 3.5 3.3c0 1.6-1.2 2.6-3.5 2.6s-3.5-1-3.5-2.6Z', fill: '#FFFFFF' }],
    ],
  },
  tieba: {
    bg: '#2563EB',
    shapes: [
      ['rect', { x: 5.5, y: 6.5, width: 13, height: 10, rx: 2.6, fill: '#FFFFFF' }],
      ['path', { d: 'M9 16.5 7.5 19l3.2-2.5H9Z', fill: '#FFFFFF' }],
      ['circle', { cx: 9.5, cy: 11.5, r: 1.1, fill: '#2563EB' }],
      ['circle', { cx: 14.5, cy: 11.5, r: 1.1, fill: '#2563EB' }],
    ],
  },
  map: {
    bg: '#0284C7',
    shapes: [
      ['path', { d: 'M12 5.4c-3 0-5.3 2.2-5.3 5.1 0 3.7 5.3 8.3 5.3 8.3s5.3-4.6 5.3-8.3c0-2.9-2.3-5.1-5.3-5.1Z', fill: '#FFFFFF' }],
      ['circle', { cx: 12, cy: 10.4, r: 2.1, fill: '#0284C7' }],
    ],
  },
  tencentvideo: {
    bg: '#FF6022',
    shapes: [
      ['path', { d: 'M7.2 6.8 16.6 12l-9.4 5.2V6.8Z', fill: '#38BDF8', 'fill-opacity': 0.85 }],
      ['path', { d: 'M8.8 7.8 17.4 12l-8.6 4.2V7.8Z', fill: '#FFFFFF' }],
    ],
  },
  iqiyi: {
    bg: '#00BE06',
    shapes: [
      ['rect', { x: 5.6, y: 6.4, width: 12.8, height: 11.2, rx: 3.4, stroke: '#FFFFFF', 'stroke-width': 1.9 }],
      ['path', { d: 'M10.2 9.4v5.2l4.6-2.6-4.6-2.6Z', fill: '#FFFFFF' }],
    ],
  },
  youku: {
    bg: '#009BFF',
    shapes: [
      ['path', { d: 'M8.2 7.4 16.4 12l-8.2 4.6', stroke: '#FFFFFF', 'stroke-width': 2.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
      ['circle', { cx: 8.2, cy: 12, r: 1.7, fill: '#FB7185' }],
    ],
  },
  mgtv: {
    bg: '#FF5F00',
    shapes: [
      ['path', { d: 'M8.2 6.6 17.2 11.4 9.6 17.4 8.2 6.6Z', fill: '#FFFFFF' }],
      ['circle', { cx: 15.8, cy: 7.4, r: 1.4, fill: '#FDE047' }],
    ],
  },
  mijia: {
    bg: '#FF6900',
    shapes: [
      ['path', { d: 'M6.4 9.2 12 5.4l5.6 3.8v7.6a1.6 1.6 0 0 1-1.6 1.6H8a1.6 1.6 0 0 1-1.6-1.6V9.2Z', fill: '#FFFFFF' }],
      ['path', { d: 'M9.6 13.4a2.4 2.4 0 0 0 4.8 0', stroke: '#FF6900', 'stroke-width': 1.8, 'stroke-linecap': 'round' }],
    ],
  },
  deepseek: {
    bg: '#4D6BFE',
    shapes: [
      ['path', { d: 'M5.6 13.8c1.4-3.8 4.8-5.8 8.7-4.8 1.6.4 2.8 1.5 3.5 3-1.4-.4-2.6-.1-3.6.8-.9.9-2.2 1.6-4.1 1.6-1.8 0-3.3-.2-4.5-.6Z', fill: '#FFFFFF' }],
      ['path', { d: 'M15.8 8.6 18.5 6.2l-.4 3.2-2.3-.8Z', fill: '#BFDBFE' }],
      ['circle', { cx: 12.6, cy: 11.1, r: 0.75, fill: '#4D6BFE' }],
    ],
  },
  doubao: {
    bg: '#3B82F6',
    shapes: [
      ['circle', { cx: 12, cy: 12.2, r: 5.8, fill: '#FFFFFF' }],
      ['circle', { cx: 10.1, cy: 11.6, r: 0.95, fill: '#2563EB' }],
      ['circle', { cx: 13.9, cy: 11.6, r: 0.95, fill: '#2563EB' }],
      ['path', { d: 'M10.3 14.3c1 .9 2.4.9 3.4 0', stroke: '#2563EB', 'stroke-width': 1.45, 'stroke-linecap': 'round' }],
    ],
  },
  kimi: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['path', { d: 'M14.8 6.4a5.8 5.8 0 1 0 2.8 10.4 4.8 4.8 0 0 1-2.8-10.4Z', fill: '#FFFFFF' }],
      ['circle', { cx: 16.4, cy: 8.6, r: 1.5, fill: '#38BDF8' }],
    ],
  },
  yuanbao: {
    bg: '#0066FF',
    shapes: [
      ['path', { d: 'M5.4 11.4h13.2l-1.8 4.8a2.4 2.4 0 0 1-2.2 1.5H9.4a2.4 2.4 0 0 1-2.2-1.5l-1.8-4.8Z', fill: '#FFFFFF' }],
      ['path', { d: 'M8.8 11.4a3.2 3.2 0 0 1 6.4 0', fill: '#93C5FD' }],
    ],
  },
  qianwen: {
    bg: '#615CED',
    shapes: [
      ['path', { d: 'M12 5.2 14.2 9.8 18.8 12l-4.6 2.2L12 18.8 9.8 14.2 5.2 12l4.6-2.2L12 5.2Z', fill: '#FFFFFF' }],
      ['circle', { cx: 12, cy: 12, r: 1.7, fill: '#615CED' }],
    ],
  },
  honorofkings: {
    bg: '#D97706',
    shapes: [
      ['path', { d: 'M5.4 16.5V8.6l3.4 2.8L12 7.2l3.2 4.2 3.4-2.8v7.9H5.4Z', fill: '#FEF3C7' }],
      ['circle', { cx: 12, cy: 13.6, r: 1.35, fill: '#D97706' }],
    ],
  },
  game: {
    bg: '#0284C7',
    shapes: [
      ['path', { d: 'M7.4 8.8h9.2c1.8 0 2.7 1.3 3 3.1l.6 3.5c.2 1.5-1 2.4-2.1 1.6l-1.9-1.6H7.8l-1.9 1.6c-1.1.8-2.3-.1-2.1-1.6l.6-3.5c.3-1.8 1.2-3.1 3-3.1Z', fill: '#FFFFFF' }],
      ['path', { d: 'M8.8 11.2v2.4M7.6 12.4h2.4', stroke: '#0284C7', 'stroke-width': 1.45, 'stroke-linecap': 'round' }],
      ['circle', { cx: 15.2, cy: 11.8, r: 0.85, fill: '#0284C7' }],
      ['circle', { cx: 16.8, cy: 13.1, r: 0.85, fill: '#0284C7' }],
    ],
  },
  appletv: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['path', { d: 'M8.5 7.6v8.8l7.4-4.4-7.4-4.4Z', fill: '#F8FAFC' }],
    ],
  },
  apple: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['path', { d: 'M12 8.4c1.3-1.1 2.8-1.1 3.9-.1 1.3 1.2 1.4 3.6.3 6.1-.7 1.6-1.6 2.7-2.6 2.7-.6 0-1.1-.3-1.6-.3s-1 .3-1.6.3c-1 0-1.9-1.1-2.6-2.7-1.1-2.5-1-4.9.3-6.1 1.1-1 2.6-1 3.9.1Z', fill: '#FFFFFF' }],
      ['path', { d: 'M12.2 5.4c.5 1 1.5 1.4 2.2 1.3-.1-.9-.8-1.7-2.2-1.3Z', fill: '#FFFFFF' }],
    ],
  },
  steam: {
    bg: '#171A21',
    sheen: 0.12,
    shapes: [
      ['circle', { cx: 15, cy: 9.2, r: 3.4, stroke: '#66C0F4', 'stroke-width': 1.9 }],
      ['circle', { cx: 15, cy: 9.2, r: 1.3, fill: '#66C0F4' }],
      ['path', { d: 'M4 16.5l5.4 2.2a2.4 2.4 0 1 0 1.8-4.4L14 11.8', stroke: '#C7D5E0', 'stroke-width': 2, 'stroke-linecap': 'round' }],
    ],
  },
  github: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['circle', { cx: 8.2, cy: 7.5, r: 1.7, stroke: '#FFFFFF', 'stroke-width': 1.6 }],
      ['circle', { cx: 15.8, cy: 8.8, r: 1.7, stroke: '#FFFFFF', 'stroke-width': 1.6 }],
      ['circle', { cx: 8.2, cy: 16.5, r: 1.7, stroke: '#FFFFFF', 'stroke-width': 1.6 }],
      ['path', { d: 'M8.2 9.2v5.6M15.8 10.5c0 2.5-2.2 3.2-7.6 3.2', stroke: '#FFFFFF', 'stroke-width': 1.65, 'stroke-linecap': 'round' }],
    ],
  },
  youtube: {
    bg: '#FF0033',
    shapes: [
      ['rect', { x: 4.8, y: 7, width: 14.4, height: 10, rx: 3, fill: '#FFFFFF' }],
      ['path', { d: 'M10.4 9.6v4.8l4.4-2.4-4.4-2.4Z', fill: '#FF0033' }],
    ],
  },
  telegram: {
    bg: '#24A1DE',
    shapes: [
      ['path', { d: 'M18.4 6.4 5.2 11.6l4.3 1.6 6.4-4.6-4.8 5.4v3.1l2.2-2 3 1.7 2.1-10.4Z', fill: '#FFFFFF' }],
    ],
  },
  discord: {
    bg: '#5865F2',
    shapes: [
      ['path', { d: 'M8.2 7.8a10.5 10.5 0 0 1 7.6 0l1 .8c1.4 1.5 2.2 4 2.2 7.1-1.2 1.1-2.6 1.7-3.8 1.7l-.8-1.3h-4.8l-.8 1.3c-1.2 0-2.6-.6-3.8-1.7 0-3.1.8-5.6 2.2-7.1l1-.8Z', fill: '#FFFFFF' }],
      ['circle', { cx: 9.8, cy: 12.6, r: 1.05, fill: '#5865F2' }],
      ['circle', { cx: 14.2, cy: 12.6, r: 1.05, fill: '#5865F2' }],
    ],
  },
  spotify: {
    bg: '#1DB954',
    shapes: [
      ['path', { d: 'M6.8 9.4c3.4-1 7.2-.8 10.4.7M7.6 12.4c2.8-.8 5.8-.6 8.6.6M8.5 15.2c2.1-.6 4.4-.4 6.5.5', stroke: '#0F172A', 'stroke-width': 1.85, 'stroke-linecap': 'round' }],
    ],
  },
  netflix: {
    bg: '#141414',
    sheen: 0.12,
    shapes: [
      ['path', { d: 'M8.2 6.2v11.6M15.8 6.2v11.6', stroke: '#B91C1C', 'stroke-width': 2.3, 'stroke-linecap': 'round' }],
      ['path', { d: 'M8.2 6.2 15.8 17.8', stroke: '#EF4444', 'stroke-width': 2.5, 'stroke-linecap': 'round' }],
    ],
  },
  weibo: {
    bg: '#E11D48',
    shapes: [
      ['ellipse', { cx: 11.4, cy: 13.4, rx: 5.5, ry: 3.8, fill: '#FFFFFF' }],
      ['circle', { cx: 11.2, cy: 13.6, r: 1.8, fill: '#E11D48' }],
      ['path', { d: 'M14.2 6.8a4.2 4.2 0 0 1 3.4 3.4M13.6 8.6a2.2 2.2 0 0 1 1.8 1.8', stroke: '#FDE047', 'stroke-width': 1.5, 'stroke-linecap': 'round' }],
    ],
  },
  zhihu: {
    bg: '#0066FF',
    shapes: [
      ['rect', { x: 6, y: 6.5, width: 5.4, height: 11, rx: 1.4, fill: '#FFFFFF' }],
      ['rect', { x: 12.8, y: 8.5, width: 5.2, height: 9, rx: 1.4, stroke: '#FFFFFF', 'stroke-width': 1.7 }],
    ],
  },
  xianyu: {
    bg: '#F59E0B',
    shapes: [
      ['path', { d: 'M5.5 12c2.2-3.2 6.8-3.8 10.2-1.4l2.8-2.1-.7 3.5.7 3.5-2.8-2.1C12.3 15.8 7.7 15.2 5.5 12Z', fill: '#FFFFFF' }],
      ['circle', { cx: 8.8, cy: 11.5, r: 0.85, fill: '#0F172A' }],
    ],
  },
  xunlei: {
    bg: '#0284C7',
    shapes: [
      ['path', { d: 'M13.5 5.4 6.8 12.6h4.6l-1.1 6 6.9-7.2h-4.6l.9-6Z', fill: '#FFFFFF' }],
    ],
  },
  quark: {
    bg: '#6366F1',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 3.6, fill: '#FFFFFF' }],
      ['ellipse', { cx: 12, cy: 12, rx: 7.4, ry: 2.6, stroke: '#A5B4FC', 'stroke-width': 1.5, transform: 'rotate(-24 12 12)' }],
    ],
  },
  dewu: {
    bg: '#06B6D4',
    shapes: [
      ['path', { d: 'M8 6.8h8l2.5 3.6L12 18.2 5.5 10.4 8 6.8Z', fill: '#FFFFFF' }],
      ['path', { d: 'M5.8 10.4h12.4M12 6.8v11.4', stroke: '#06B6D4', 'stroke-width': 1.25 }],
    ],
  },
  zhipin: {
    bg: '#00BEBD',
    shapes: [
      ['rect', { x: 5.5, y: 8.4, width: 13, height: 9.2, rx: 2.2, fill: '#FFFFFF' }],
      ['path', { d: 'M9.5 8.4V7a1.5 1.5 0 0 1 1.5-1.5h2A1.5 1.5 0 0 1 14.5 7v1.4', stroke: '#FFFFFF', 'stroke-width': 1.6 }],
      ['path', { d: 'M9.5 12.8 12 14.2l2.5-1.4', stroke: '#00BEBD', 'stroke-width': 1.6, 'stroke-linecap': 'round' }],
    ],
  },
  auto: {
    bg: '#F59E0B',
    shapes: [
      ['path', { d: 'M5.8 13.5 7.4 9.5h9.2l1.6 4v3.1H5.8v-3.1Z', fill: '#FFFFFF' }],
      ['circle', { cx: 8.6, cy: 14.8, r: 1.2, fill: '#F59E0B' }],
      ['circle', { cx: 15.4, cy: 14.8, r: 1.2, fill: '#F59E0B' }],
    ],
  },
  travel: {
    bg: '#2563EB',
    shapes: [
      ['path', { d: 'M5.5 13.4 18.2 7.2l-3.6 10.6-3.2-3.4-3.2 1.8.6-2.8-3.3 0Z', fill: '#FFFFFF' }],
    ],
  },
  rail: {
    bg: '#1D4ED8',
    shapes: [
      ['rect', { x: 7, y: 5.6, width: 10, height: 11, rx: 3, fill: '#FFFFFF' }],
      ['rect', { x: 8.8, y: 7.5, width: 6.4, height: 3.2, rx: 1, fill: '#1D4ED8' }],
      ['circle', { cx: 9.6, cy: 13.8, r: 0.9, fill: '#1D4ED8' }],
      ['circle', { cx: 14.4, cy: 13.8, r: 0.9, fill: '#1D4ED8' }],
      ['path', { d: 'M8.5 18.6 10 16.6M15.5 18.6 14 16.6', stroke: '#FFFFFF', 'stroke-width': 1.6, 'stroke-linecap': 'round' }],
    ],
  },
  doc: {
    bg: '#2563EB',
    shapes: [
      ['rect', { x: 6.2, y: 5.5, width: 11.6, height: 13, rx: 2, fill: '#FFFFFF' }],
      ['path', { d: 'M8.8 9.5h6.4M8.8 12.2h6.4M8.8 14.9h4.2', stroke: '#2563EB', 'stroke-width': 1.5, 'stroke-linecap': 'round' }],
    ],
  },
  meeting: {
    bg: '#006EFF',
    shapes: [
      ['rect', { x: 5.2, y: 7.6, width: 9.8, height: 8.8, rx: 2.2, fill: '#FFFFFF' }],
      ['path', { d: 'M15 10.6l3.8-2.2v7.2L15 13.4v-2.8Z', fill: '#93C5FD' }],
    ],
  },
  capcut: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['path', { d: 'M7 8.2 17 15.8M17 8.2 7 15.8', stroke: '#FFFFFF', 'stroke-width': 2.1, 'stroke-linecap': 'round' }],
      ['circle', { cx: 7, cy: 8.2, r: 1.5, fill: '#38BDF8' }],
      ['circle', { cx: 7, cy: 15.8, r: 1.5, fill: '#38BDF8' }],
    ],
  },
  news: {
    bg: '#EF4444',
    shapes: [
      ['rect', { x: 5.6, y: 6.4, width: 12.8, height: 11.2, rx: 2.2, fill: '#FFFFFF' }],
      ['rect', { x: 7.6, y: 8.5, width: 4, height: 3.6, rx: 0.8, fill: '#EF4444' }],
      ['path', { d: 'M13.2 9h3.2M13.2 11.5h3.2M7.6 14.5h8.8', stroke: '#EF4444', 'stroke-width': 1.4, 'stroke-linecap': 'round' }],
    ],
  },
  live: {
    bg: '#F59E0B',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 2.2, fill: '#FFFFFF' }],
      ['path', { d: 'M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M6.2 6.2a8.2 8.2 0 0 0 0 11.6M17.8 6.2a8.2 8.2 0 0 1 0 11.6', stroke: '#FFFFFF', 'stroke-width': 1.6, 'stroke-linecap': 'round' }],
    ],
  },
  coolapk: {
    bg: '#11AB60',
    shapes: [
      ['circle', { cx: 9.5, cy: 12, r: 3.2, stroke: '#FFFFFF', 'stroke-width': 2 }],
      ['path', { d: 'M13.5 8.8 17.5 12l-4 3.2', stroke: '#FFFFFF', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  spark: {
    bg: '#10A37F',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 5.8, stroke: '#FFFFFF', 'stroke-width': 1.8 }],
      ['path', { d: 'M12 6.2v11.6M6.2 12h11.6M8 8l8 8M16 8l-8 8', stroke: '#FFFFFF', 'stroke-width': 1.3, 'stroke-linecap': 'round' }],
    ],
  },
  sunburst: {
    bg: '#D97757',
    shapes: [
      ['path', { d: 'M12 5.5v13M5.5 12h13M7.4 7.4l9.2 9.2M16.6 7.4l-9.2 9.2', stroke: '#FFFFFF', 'stroke-width': 2, 'stroke-linecap': 'round' }],
    ],
  },
  google: {
    bg: '#FFFFFF',
    sheen: 0,
    shapes: [
      ['rect', { x: 0.5, y: 0.5, width: 23, height: 23, rx: 5.5, stroke: '#CBD5E1', 'stroke-width': 1 }],
      ['path', { d: 'M16.8 12.2H12v2.4h2.8a3 3 0 1 1-.9-3.5l1.8-1.8A5.6 5.6 0 1 0 17.5 12c0-.4 0-.7-.1-1h-.6Z', fill: '#2563EB' }],
    ],
  },
  instagram: {
    bg: '#E1306C',
    shapes: [
      ['rect', { x: 5.8, y: 5.8, width: 12.4, height: 12.4, rx: 3.6, stroke: '#FFFFFF', 'stroke-width': 1.8 }],
      ['circle', { cx: 12, cy: 12, r: 2.9, stroke: '#FFFFFF', 'stroke-width': 1.8 }],
      ['circle', { cx: 15.5, cy: 8.5, r: 0.85, fill: '#FFFFFF' }],
    ],
  },
  whatsapp: {
    bg: '#25D366',
    shapes: [
      ['path', { d: 'M12 5.5a6.3 6.3 0 0 0-5.4 9.5L5.8 18.2l3.3-.8A6.3 6.3 0 1 0 12 5.5Z', fill: '#FFFFFF' }],
      ['path', { d: 'M9.8 10.1c.3 1.8 1.9 3.4 3.8 3.8', stroke: '#25D366', 'stroke-width': 1.8, 'stroke-linecap': 'round' }],
    ],
  },
  xwing: {
    bg: '#0F172A',
    sheen: 0.12,
    shapes: [
      ['path', { d: 'M7.2 6.8 16.8 17.2M16.8 6.8 7.2 17.2', stroke: '#FFFFFF', 'stroke-width': 2.1, 'stroke-linecap': 'round' }],
    ],
  },

  // ── OpenWrt / FerroOS App Store Core Plugins (#18) ──────────────────
  mihomo: {
    bg: '#2563EB',
    shapes: [
      ['path', { d: 'M5.2 16.8V9.2l3.8-3 3 2.4 3-2.4 3.8 3v7.6a1.8 1.8 0 0 1-1.8 1.8H7a1.8 1.8 0 0 1-1.8-1.8Z', fill: '#FFFFFF' }],
      ['circle', { cx: 9.6, cy: 13, r: 1.2, fill: '#1D4ED8' }],
      ['circle', { cx: 14.4, cy: 13, r: 1.2, fill: '#1D4ED8' }],
    ],
  },
  tailscale: {
    bg: '#1E293B',
    sheen: 0.14,
    shapes: [
      ['circle', { cx: 7.2, cy: 7.2, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
      ['circle', { cx: 12, cy: 7.2, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 16.8, cy: 7.2, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
      ['circle', { cx: 7.2, cy: 12, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 12, cy: 12, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 16.8, cy: 12, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 7.2, cy: 16.8, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
      ['circle', { cx: 12, cy: 16.8, r: 1.65, fill: '#FFFFFF' }],
      ['circle', { cx: 16.8, cy: 16.8, r: 1.55, fill: '#94A3B8', 'fill-opacity': 0.45 }],
    ],
  },
  zerotier: {
    bg: '#D97706',
    shapes: [
      ['path', { d: 'M7 6.8h10M12 6.8v10.8', stroke: '#FFFFFF', 'stroke-width': 2.1, 'stroke-linecap': 'round' }],
      ['circle', { cx: 12, cy: 12.4, r: 4.1, stroke: '#FEF3C7', 'stroke-width': 1.85 }],
    ],
  },
  adguard: {
    bg: '#10B981',
    shapes: [
      ['path', { d: 'M12 4.2 5.6 7v4.8c0 4.3 2.7 8.1 6.4 9.5 3.7-1.4 6.4-5.2 6.4-9.5V7L12 4.2Z', fill: '#FFFFFF', 'fill-opacity': 0.24, stroke: '#FFFFFF', 'stroke-width': 1.75 }],
      ['path', { d: 'M9 12.2l2 2 4.2-4.3', stroke: '#FFFFFF', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  lucky: {
    bg: '#0284C7',
    shapes: [
      ['circle', { cx: 9.6, cy: 9.6, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.92 }],
      ['circle', { cx: 14.4, cy: 9.6, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.72 }],
      ['circle', { cx: 9.6, cy: 14.4, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.72 }],
      ['circle', { cx: 14.4, cy: 14.4, r: 3.1, fill: '#FFFFFF', 'fill-opacity': 0.92 }],
    ],
  },
  openlist: {
    bg: '#F59E0B',
    shapes: [
      ['path', { d: 'M4.8 7.8A1.8 1.8 0 0 1 6.6 6h3.6l1.6 1.8h5.6A1.8 1.8 0 0 1 19.2 9.6v7A1.8 1.8 0 0 1 17.4 18.4H6.6a1.8 1.8 0 0 1-1.8-1.8V7.8Z', fill: '#FFFFFF' }],
      ['path', { d: 'M8.8 13.2h6.4', stroke: '#D97706', 'stroke-width': 1.65, 'stroke-linecap': 'round' }],
    ],
  },
  aria2: {
    bg: '#4F46E5',
    shapes: [
      ['path', { d: 'M12 5.4v9m0 0-3.6-3.6m3.6 3.6 3.6-3.6M6.4 18.2h11.2', stroke: '#FFFFFF', 'stroke-width': 2.05, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  docker: {
    bg: '#0EA5E9',
    shapes: [
      ['rect', { x: 5.2, y: 10, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF' }],
      ['rect', { x: 9.1, y: 10, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF' }],
      ['rect', { x: 13, y: 10, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF' }],
      ['rect', { x: 9.1, y: 6.4, width: 3.1, height: 2.8, rx: 0.6, fill: '#FFFFFF', 'fill-opacity': 0.85 }],
      ['path', { d: 'M4.4 14h14c1.1 0 2-.5 2.4-1.3-.8 3.4-3.5 5.4-8.4 5.4-4.6 0-7.2-1.7-8-4.1Z', fill: '#FFFFFF' }],
    ],
  },
  smartdns: {
    bg: '#0D9488',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 6.8, stroke: '#FFFFFF', 'stroke-width': 1.75 }],
      ['path', { d: 'M5.4 12h13.2M12 5.4c2.2 2 2.2 11.2 0 13.2M12 5.4c-2.2 2-2.2 11.2 0 13.2', stroke: '#FFFFFF', 'stroke-width': 1.35 }],
    ],
  },
  frpc: {
    bg: '#2563EB',
    shapes: [
      ['path', { d: 'M7.4 8.4 3.8 12l3.6 3.6M16.6 8.4l3.6 3.6-3.6 3.6M13.8 5.8l-3.6 12.4', stroke: '#FFFFFF', 'stroke-width': 1.95, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
  wireguard: {
    bg: '#DC2626',
    shapes: [
      ['circle', { cx: 12, cy: 12, r: 6.2, stroke: '#FFFFFF', 'stroke-width': 1.85 }],
      ['circle', { cx: 12, cy: 12, r: 2.4, fill: '#FFFFFF' }],
      ['path', { d: 'M12 5.8v3.8M17.4 15.2l-3.2-1.9M6.6 15.2l3.2-1.9', stroke: '#FFFFFF', 'stroke-width': 1.7, 'stroke-linecap': 'round' }],
    ],
  },
  samba: {
    bg: '#0F766E',
    shapes: [
      ['rect', { x: 5.4, y: 6.2, width: 13.2, height: 5, rx: 1.5, fill: '#FFFFFF' }],
      ['rect', { x: 5.4, y: 12.8, width: 13.2, height: 5, rx: 1.5, fill: '#99F6E4' }],
      ['circle', { cx: 8.2, cy: 8.7, r: 0.85, fill: '#0F766E' }],
      ['circle', { cx: 8.2, cy: 15.3, r: 0.85, fill: '#0F766E' }],
    ],
  },
  singbox: {
    bg: '#3B82F6',
    shapes: [
      ['path', { d: 'M12 5.2 18.2 8.6v6.8L12 18.8 5.8 15.4V8.6L12 5.2Z', fill: '#FFFFFF', 'fill-opacity': 0.22, stroke: '#FFFFFF', 'stroke-width': 1.75, 'stroke-linejoin': 'round' }],
      ['path', { d: 'M5.8 8.6 12 12l6.2-3.4M12 12v6.8', stroke: '#FFFFFF', 'stroke-width': 1.65, 'stroke-linejoin': 'round' }],
    ],
  },
  xray: {
    bg: '#0369A1',
    shapes: [
      ['path', { d: 'M6.8 6.8 17.2 17.2M17.2 6.8 6.8 17.2', stroke: '#FFFFFF', 'stroke-width': 2.15, 'stroke-linecap': 'round' }],
      ['circle', { cx: 12, cy: 12, r: 2.3, fill: '#38BDF8', stroke: '#FFFFFF', 'stroke-width': 1.2 }],
    ],
  },
  ddnsto: {
    bg: '#0D9488',
    shapes: [
      ['path', { d: 'M8.8 14.8H7.6a3 3 0 0 1 0-6h2.2M15.2 9.2h1.2a3 3 0 0 1 0 6h-2.2M9.2 12h5.6', stroke: '#FFFFFF', 'stroke-width': 1.95, 'stroke-linecap': 'round' }],
    ],
  },
  ipsec: {
    bg: '#0F766E',
    shapes: [
      ['path', { d: 'M12 4.2 5.8 6.9v4.8c0 4.4 2.7 8.4 6.2 9.6 3.5-1.2 6.2-5.2 6.2-9.6V6.9L12 4.2Z', fill: '#FFFFFF', 'fill-opacity': 0.22, stroke: '#FFFFFF', 'stroke-width': 1.7 }],
      ['rect', { x: 9.4, y: 11.2, width: 5.2, height: 4.2, rx: 1, fill: '#FFFFFF' }],
      ['path', { d: 'M10.4 11.2V9.8a1.6 1.6 0 1 1 3.2 0v1.4', stroke: '#FFFFFF', 'stroke-width': 1.5, 'stroke-linecap': 'round' }],
    ],
  },
  pppoe: {
    bg: '#0891B2',
    shapes: [
      ['rect', { x: 6.2, y: 7, width: 11.6, height: 8, rx: 1.8, fill: '#FFFFFF' }],
      ['path', { d: 'M9.5 15v3M14.5 15v3M9 9.6v2.2M12 9.6v2.2M15 9.6v2.2', stroke: '#0891B2', 'stroke-width': 1.55, 'stroke-linecap': 'round' }],
    ],
  },
  prplmesh: {
    bg: '#2563EB',
    shapes: [
      ['path', { d: 'M12 7.2 7.4 15.2h9.2L12 7.2Z', stroke: '#93C5FD', 'stroke-width': 1.6, 'stroke-linejoin': 'round' }],
      ['circle', { cx: 12, cy: 7.2, r: 2.1, fill: '#FFFFFF' }],
      ['circle', { cx: 7.4, cy: 15.2, r: 2.1, fill: '#FFFFFF' }],
      ['circle', { cx: 16.6, cy: 15.2, r: 2.1, fill: '#FFFFFF' }],
    ],
  },
  terminal: {
    bg: '#334155',
    sheen: 0.14,
    shapes: [
      ['path', { d: 'M6.8 9.2 10.2 12l-3.4 2.8M11.8 15.2h5.2', stroke: '#38BDF8', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }],
    ],
  },
};

// Monogram code -> vector brand spec lookup so legacy renderMonogramBadgeSvg calls also render full vector artwork!
export const MONOGRAM_SPEC_MAP = {
  TS: 'tailscale',
  ZT: 'zerotier',
  FRP: 'frpc',
  A2: 'aria2',
  SB: 'singbox',
  XR: 'xray',
  MH: 'mihomo',
  OC: 'mihomo',
  LK: 'lucky',
  DD: 'ddnsto',
  PM: 'prplmesh',
  IP: 'ipsec',
  PP: 'pppoe',
  AG: 'adguard',
  DK: 'docker',
  OL: 'openlist',
  AL: 'openlist',
  SD: 'smartdns',
  WG: 'wireguard',
  SM: 'samba',
  微: 'wechat',
  抖: 'douyin',
  红: 'xiaohongshu',
  B: 'bilibili',
  拼: 'pinduoduo',
  淘: 'taobao',
  京: 'jd',
  支: 'alipay',
  美: 'meituan',
  快: 'kuaishou',
  QQ: 'qq',
  云: 'cloudmusic',
  飞: 'feishu',
  钉: 'dingtalk',
  盘: 'baidunetdisk',
  视: 'tencentvideo',
  奇: 'iqiyi',
  MI: 'mijia',
  DS: 'deepseek',
  豆: 'doubao',
  王: 'honorofkings',
  AP: 'apple',
  ST: 'steam',
  GH: 'github',
  YT: 'youtube',
  TG: 'telegram',
  DC: 'discord',
};

// Ordered specific-first to avoid substring collisions: [regex, monogram, accentHex, glyphSpecKey]
const RULES = [
  // Consumer & L7 DPI Applications
  [/企业微信|wecom|wework/i, '企', '#2563EB', 'wecom'],
  [/百度贴吧|贴吧|tieba/i, '吧', '#2563EB', 'tieba'],
  [/百度网盘|baidu.?netdisk/i, '盘', '#06A7FF', 'baidunetdisk'],
  [/百度地图|baidu.?map/i, '图', '#0284C7', 'map'],
  [/qq\s*音乐|qqmusic/i, '乐', '#10B981', 'qqmusic'],
  [/汽水音乐|qishui|luna\.douyin/i, '汽', '#06B6D4', 'qishui'],
  [/腾讯元宝|元宝|yuanbao/i, '元', '#0066FF', 'yuanbao'],
  [/腾讯文档|tencent.?doc|docs\.qq/i, '文', '#2563EB', 'doc'],
  [/腾讯视频|tencent.?video/i, '视', '#FF6022', 'tencentvideo'],
  [/腾讯会议|voov|tencent.?meeting/i, '会', '#006EFF', 'meeting'],
  [/抖音|douyin|tiktok/i, '抖', '#13111C', 'douyin'],
  [/微信|wechat|weixin/i, '微', '#07C160', 'wechat'],
  [/京东|\bjd\b|jingdong/i, '京', '#E11D48', 'jd'],
  [/小米|米家|xiaomi|miui|mijia/i, 'MI', '#FF6900', 'mijia'],
  [/deepseek/i, 'DS', '#4D6BFE', 'deepseek'],
  [/\bkimi\b|moonshot/i, 'KM', '#1E293B', 'kimi'],
  [/通义千问|通义|qianwen|tongyi/i, '问', '#615CED', 'qianwen'],
  [/喜马拉雅|ximalaya/i, '喜', '#EA580C', 'live'],
  [/拼多多|pinduoduo|\bpdd\b/i, '拼', '#E02E24', 'pinduoduo'],
  [/小红书|xiaohongshu|rednote/i, '红', '#FF2442', 'xiaohongshu'],
  [/豆包|doubao/i, '豆', '#3B82F6', 'doubao'],
  [/支付宝|alipay/i, '支', '#1677FF', 'alipay'],
  [/淘宝|天猫|taobao|tmall/i, '淘', '#FF5000', 'taobao'],
  [/得物|dewu|poizon/i, '物', '#06B6D4', 'dewu'],
  [/boss直聘|zhipin/i, '聘', '#00BEBD', 'zhipin'],
  [/懂车帝|dongchedi/i, '车', '#F59E0B', 'auto'],
  [/高德|amap|autonavi/i, '高', '#0284C7', 'map'],
  [/(^|[^a-z])qq([^a-z]|$)/i, 'QQ', '#0EA5E9', 'qq'],
  [/爱奇艺|iqiyi/i, '奇', '#00BE06', 'iqiyi'],
  [/闲鱼|xianyu|goofish/i, '鱼', '#F59E0B', 'xianyu'],
  [/迅雷|xunlei/i, '迅', '#0284C7', 'xunlei'],
  [/钉钉|dingtalk/i, '钉', '#007FFF', 'dingtalk'],
  [/哔哩|bili|b站/i, 'B', '#FB7299', 'bilibili'],
  [/夸克|quark/i, '夸', '#6366F1', 'quark'],
  [/美团|点评|meituan/i, '美', '#FFB000', 'meituan'],
  [/apple\s*tv/i, 'TV', '#1E293B', 'appletv'],
  [/apple|app\s*store|icloud|苹果/i, 'AP', '#1E293B', 'apple'],
  [/微博|weibo/i, '微', '#E11D48', 'weibo'],
  [/快手|kuaishou/i, '快', '#FF5000', 'kuaishou'],
  [/知乎|zhihu/i, '知', '#0066FF', 'zhihu'],
  [/网易云|cloudmusic/i, '云', '#E11D48', 'cloudmusic'],
  [/优酷|youku/i, '优', '#009BFF', 'youku'],
  [/芒果|mgtv|mangotv/i, '芒', '#FF5F00', 'mgtv'],
  [/飞书|feishu|lark/i, '飞', '#2563EB', 'feishu'],
  [/阿里云盘|alipan|aliyundrive/i, '盘', '#6366F1', 'alipan'],
  [/携程|ctrip/i, '携', '#2563EB', 'travel'],
  [/滴滴|didi/i, '滴', '#F97316', 'auto'],
  [/饿了么|eleme|ele\.me/i, '饿', '#0097FF', 'eleme'],
  [/王者荣耀|honor\s*of\s*kings/i, '王', '#D97706', 'honorofkings'],
  [/和平精英|pubg/i, '平', '#D97706', 'game'],
  [/原神|genshin/i, '原', '#615CED', 'qianwen'],
  [/英雄联盟|lolm|\blol\b/i, 'LO', '#0284C7', 'game'],
  [/steam/i, 'ST', '#171A21', 'steam'],
  [/github/i, 'GH', '#1E293B', 'github'],
  [/youtube/i, 'YT', '#FF0033', 'youtube'],
  [/telegram/i, 'TG', '#24A1DE', 'telegram'],
  [/chat[\s-]?gpt/i, 'GP', '#10A37F', 'spark'],
  [/wps/i, 'W', '#E11D48', 'doc'],
  [/剪映|capcut|jianying/i, '剪', '#1E293B', 'capcut'],
  [/今日头条|头条|toutiao/i, '头', '#EF4444', 'news'],
  [/12306/i, '铁', '#1D4ED8', 'rail'],
  [/酷安|coolapk/i, '酷', '#11AB60', 'coolapk'],
  [/酷狗|kugou/i, '酷', '#0284C7', 'qqmusic'],
  [/虎牙|huya/i, '虎', '#F59E0B', 'live'],
  [/斗鱼|douyu/i, '鱼', '#F97316', 'live'],
  [/google|gemini|谷歌/i, 'G', '#2563EB', 'google'],
  [/claude/i, 'CL', '#D97757', 'sunburst'],
  [/discord/i, 'DC', '#5865F2', 'discord'],
  [/spotify/i, 'SP', '#1DB954', 'spotify'],
  [/netflix/i, 'N', '#141414', 'netflix'],
  [/twitter|x\s*\/\s*twitter|^x$/i, 'X', '#0F172A', 'xwing'],
  [/whatsapp/i, 'WA', '#25D366', 'whatsapp'],
  [/instagram/i, 'IG', '#E1306C', 'instagram'],
  [/百度(?!.*pcdn)|baidu/i, '度', '#2932E1', 'baidu'],

  // OpenWrt / App Store Core Extensions
  [/mihomo|openclash|clash/i, 'MH', '#2563EB', 'mihomo'],
  [/tailscale/i, 'TS', '#1E293B', 'tailscale'],
  [/zerotier/i, 'ZT', '#D97706', 'zerotier'],
  [/adguard/i, 'AG', '#10B981', 'adguard'],
  [/\blucky\b/i, 'LK', '#0284C7', 'lucky'],
  [/openlist|\balist\b/i, 'OL', '#F59E0B', 'openlist'],
  [/aria2/i, 'A2', '#4F46E5', 'aria2'],
  [/docker/i, 'DK', '#0EA5E9', 'docker'],
  [/smartdns/i, 'SD', '#0D9488', 'smartdns'],
  [/\bfrpc?\b|内网穿透/i, 'FRP', '#2563EB', 'frpc'],
  [/wireguard/i, 'WG', '#DC2626', 'wireguard'],
  [/samba|ksmbd|\bsmb\b|cifs/i, 'SM', '#0F766E', 'samba'],
  [/sing-?box/i, 'SB', '#3B82F6', 'singbox'],
  [/xray/i, 'XR', '#0369A1', 'xray'],
  [/ddnsto/i, 'DD', '#0D9488', 'ddnsto'],
  [/ipsec/i, 'IP', '#0F766E', 'ipsec'],
  [/pppoe/i, 'PP', '#0891B2', 'pppoe'],
  [/prplmesh|easymesh|zmesh/i, 'PM', '#2563EB', 'prplmesh'],
  [/ttyd|iperf|tcpdump|ethtool|htop|mtr|vnstat|openssh|nano/i, 'SH', '#334155', 'terminal'],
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
