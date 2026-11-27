import React from 'react';

interface BrandLogoProps {
  className?: string;
}

/**
 * LanDocShare 极简水利规划知识库共享品牌图标（AC-2 蓝点终版）：
 * 午夜深蓝底 + 一体化流动纯白 L 书脊水波 + 两道天青渐变刀锋水脉 + 左下水蓝共享节点
 */
export const BrandLogo: React.FC<BrandLogoProps> = ({ className = 'h-9 w-9' }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 512 512"
    fill="none"
    className={className}
    aria-label="LanDocShare Logo"
  >
    <defs>
      <linearGradient id="ldsBgAC2" x1="20" y1="20" x2="492" y2="492" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#091830" />
        <stop offset="55%" stopColor="#0E3468" />
        <stop offset="100%" stopColor="#0E5C9E" />
      </linearGradient>
      <linearGradient id="ldsWaveTop" x1="224" y1="136" x2="398" y2="210" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#38BDF8" />
        <stop offset="100%" stopColor="#2DD4BF" />
      </linearGradient>
      <linearGradient id="ldsWaveMid" x1="224" y1="216" x2="398" y2="290" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#7DD3FC" stopOpacity="0.92" />
        <stop offset="100%" stopColor="#5EEAD4" stopOpacity="0.88" />
      </linearGradient>
    </defs>
    <rect x="20" y="20" width="472" height="472" rx="112" fill="url(#ldsBgAC2)" />
    <rect x="22" y="22" width="468" height="468" rx="110" stroke="#38BDF8" strokeOpacity="0.24" strokeWidth="4" />
    <path
      d="M 122 128 C 122 112 135 99 151 99 L 173 99 C 189 99 202 112 202 128 L 202 310 C 202 328 214 334 234 326 C 276 308, 314 314, 344 336 C 364 350, 382 350, 398 338 L 398 384 C 378 402, 348 402, 320 382 C 292 362, 260 362, 224 382 C 192 400, 152 402, 134 386 C 126 378, 122 366, 122 352 Z"
      fill="#FFFFFF"
    />
    <path
      d="M 238 168 C 274 136, 314 138, 344 162 C 364 178, 382 178, 398 166 L 398 206 C 378 222, 352 220, 328 200 C 302 178, 272 178, 238 208 Z"
      fill="url(#ldsWaveTop)"
    />
    <path
      d="M 238 244 C 274 212, 314 214, 344 238 C 364 254, 382 254, 398 242 L 398 282 C 378 298, 352 296, 328 276 C 302 254, 272 254, 238 284 Z"
      fill="url(#ldsWaveMid)"
    />
    <circle cx="162" cy="355" r="15" fill="#0EA5E9" />
  </svg>
);
