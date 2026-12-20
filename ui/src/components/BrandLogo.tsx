interface BrandLogoProps {
  size?: number;
  className?: string;
}

export function BrandLogo({ size = 28, className = "" }: BrandLogoProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient
          id="ad-shield-grad"
          x1="3"
          y1="2"
          x2="33"
          y2="34"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#15B392" />
          <stop offset="52%" stopColor="#1C89BF" />
          <stop offset="100%" stopColor="#225EE3" />
        </linearGradient>
        <linearGradient
          id="ad-specular"
          x1="18"
          y1="3"
          x2="18"
          y2="20"
          gradientUnits="userSpaceOnUse"
        >
          <stop offset="0%" stopColor="#FFFFFF" stopOpacity="0.34" />
          <stop offset="100%" stopColor="#FFFFFF" stopOpacity="0" />
        </linearGradient>
      </defs>

      {/* macOS squircle tile */}
      <rect
        x="1"
        y="1"
        width="34"
        height="34"
        rx="9.5"
        fill="url(#ad-shield-grad)"
      />
      <rect
        x="1.5"
        y="1.5"
        width="33"
        height="33"
        rx="9"
        stroke="rgba(255,255,255,0.22)"
        strokeWidth="1"
      />
      <path
        d="M10.5 2H25.5C30.2 2 34 5.8 34 10.5V15C27 17.5 11 17.5 2 14.5V10.5C2 5.8 5.8 2 10.5 2Z"
        fill="url(#ad-specular)"
      />

      {/* Precision Shield + Aperture Lens */}
      <path
        d="M18 7.6L26.5 11.1V17.4C26.5 22.8 22.85 26.85 18 28.6C13.15 26.85 9.5 22.8 9.5 17.4V11.1L18 7.6Z"
        fill="rgba(255,255,255,0.16)"
        stroke="#FFFFFF"
        strokeWidth="1.7"
        strokeLinejoin="round"
      />
      <circle
        cx="18"
        cy="17.5"
        r="3.8"
        stroke="#FFFFFF"
        strokeWidth="1.7"
      />
      <circle cx="18" cy="17.5" r="1.4" fill="#FFFFFF" />
    </svg>
  );
}
