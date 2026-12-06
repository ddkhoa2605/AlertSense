"use client";

// Cảnh WebGL của landing page (Three.js r160): 12.000 hạt trong một BufferGeometry, cố định sau toàn trang.
// - Đầu trang: hạt tụ thành nút thắt của logo AlertSense ("orb") ở khung bên phải hero.
// - Cuộn xuống: hạt tan ra thành trường rộng ("field"), camera bay vào, trường trôi về phía người xem theo tốc độ cuộn.
// - Cuối trang: hạt tụ lại thành logo quanh lời mời đăng nhập.
// Màu đọc từ token CSS của landing (--ls-point-*, --tp), nên theo giao diện sáng / tối của app. Giảm chuyển động: một
// khung đứng yên ở trạng thái đầu trang.

import { useEffect, useRef } from "react";
import * as THREE from "three";

const COUNT = 12000;
const ORB_SCALE = 175;
const FIELD = { x: 1300, y: 800, z: 1400 };

const VERT = /* glsl */ `
  attribute vec3 aOrb;
  attribute vec3 aField;
  attribute float aSeed;
  attribute float aRed;
  uniform float uMix;
  uniform float uTime;
  uniform float uFlow;
  uniform float uSize;
  uniform float uPixelRatio;
  uniform float uRot;
  uniform vec3 uOrbOffset;
  varying float vRed;
  varying float vSeed;
  varying float vDepth;
  void main() {
    float c = cos(uRot), s = sin(uRot);
    vec3 orb = vec3(aOrb.x * c + aOrb.z * s, aOrb.y, -aOrb.x * s + aOrb.z * c) + uOrbOffset;
    vec3 field = aField;
    // trường hạt trôi theo trục z (vòng lặp), uFlow tăng khi cuộn xuống
    field.z = mod(aField.z + uFlow + ${(FIELD.z / 2).toFixed(1)}, ${FIELD.z.toFixed(1)}) - ${(FIELD.z / 2).toFixed(1)};
    vec3 drift = (1.0 + 7.0 * (1.0 - uMix)) * vec3(sin(uTime * 0.6 + aSeed * 40.0), cos(uTime * 0.5 + aSeed * 31.0), sin(uTime * 0.4 + aSeed * 17.0));
    vec3 pos = mix(field, orb, uMix) + drift;
    vec4 mv = modelViewMatrix * vec4(pos, 1.0);
    gl_Position = projectionMatrix * mv;
    gl_PointSize = min(uSize * uPixelRatio * (300.0 / max(1.0, -mv.z)), 9.0 * uPixelRatio); // hạt sát camera không phình to
    vRed = aRed;
    vSeed = aSeed;
    vDepth = -mv.z;
  }
`;

const FRAG = /* glsl */ `
  uniform vec3 uColor;
  uniform vec3 uColorHi;
  uniform vec3 uRedColor;
  uniform float uOpacity;
  uniform float uDensity;
  uniform float uFog;
  uniform float uTime;
  varying float vRed;
  varying float vSeed;
  varying float vDepth;
  void main() {
    if (vSeed > uDensity) discard; // thưa dần khi cuộn xuống
    float d = length(gl_PointCoord - 0.5);
    if (d > 0.5) discard;
    float soft = smoothstep(0.5, 0.0, d);
    float fog = exp(-uFog * uFog * vDepth * vDepth);
    float twinkle = 0.75 + 0.25 * sin(uTime * 2.0 + vSeed * 60.0);
    vec3 col = mix(uColor, uColorHi, soft * twinkle);
    col = mix(col, uRedColor, vRed);
    gl_FragColor = vec4(col, soft * uOpacity * fog * twinkle);
  }
`;

function tokenColor(el: Element, name: string): THREE.Color {
  const c = document.createElement("canvas");
  c.width = c.height = 1;
  const x = c.getContext("2d")!;
  x.fillStyle = getComputedStyle(el).getPropertyValue(name).trim() || "gray";
  x.fillRect(0, 0, 1, 1);
  const d = x.getImageData(0, 0, 1, 1).data;
  return new THREE.Color(d[0] / 255, d[1] / 255, d[2] / 255);
}

/** Điểm của phần xanh trong logo, chuẩn hoá về [-1, 1]. */
function sampleLogo(): Promise<{ x: number; y: number }[]> {
  return new Promise((resolve) => {
    const img = new Image();
    img.onload = () => {
      const S = 200;
      const c = document.createElement("canvas");
      c.width = c.height = S;
      const x = c.getContext("2d")!;
      x.drawImage(img, 0, 0, S, S);
      const d = x.getImageData(0, 0, S, S).data;
      const pts: { x: number; y: number }[] = [];
      for (let py = 0; py < S; py++)
        for (let px = 0; px < S; px++) {
          const i = (py * S + px) * 4;
          if (d[i + 3] > 128 && d[i + 2] - d[i] > 60) pts.push({ x: (px / S) * 2 - 1, y: (py / S) * 2 - 1 });
        }
      resolve(pts);
    };
    img.onerror = () => resolve([]);
    img.src = "/images/logo.png";
  });
}

const smooth = (a: number, b: number, x: number) => {
  const t = Math.min(1, Math.max(0, (x - a) / (b - a)));
  return t * t * (3 - 2 * t);
};

export function ParticleScene({ heroAnchorId, endAnchorId }: { heroAnchorId: string; endAnchorId: string }) {
  const host = useRef<HTMLDivElement>(null);
  const callA = useRef<HTMLDivElement>(null);
  const callB = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: false, powerPreference: "high-performance" });
    } catch {
      return; // không có WebGL: trang vẫn đủ nội dung
    }
    renderer.setPixelRatio(Math.min(2, window.devicePixelRatio || 1));
    renderer.setSize(window.innerWidth, window.innerHeight);
    el.prepend(renderer.domElement);
    renderer.domElement.className = "ls-gl";

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(60, window.innerWidth / window.innerHeight, 1, 4000);
    camera.position.z = 600;

    const geo = new THREE.BufferGeometry();
    const orb = new Float32Array(COUNT * 3);
    const field = new Float32Array(COUNT * 3);
    const seed = new Float32Array(COUNT);
    const red = new Float32Array(COUNT);
    for (let i = 0; i < COUNT; i++) {
      field[i * 3] = (Math.random() - 0.5) * FIELD.x;
      field[i * 3 + 1] = (Math.random() - 0.5) * FIELD.y;
      field[i * 3 + 2] = (Math.random() - 0.5) * FIELD.z;
      seed[i] = Math.random();
      red[i] = Math.random() < 0.03 ? 1 : 0;
    }
    geo.setAttribute("position", new THREE.BufferAttribute(field.slice(), 3));
    geo.setAttribute("aField", new THREE.BufferAttribute(field, 3));
    geo.setAttribute("aOrb", new THREE.BufferAttribute(orb, 3));
    geo.setAttribute("aSeed", new THREE.BufferAttribute(seed, 1));
    geo.setAttribute("aRed", new THREE.BufferAttribute(red, 1));

    const uniforms = {
      uMix: { value: 1 },
      uTime: { value: 0 },
      uFlow: { value: 0 },
      uSize: { value: 5 },
      uPixelRatio: { value: renderer.getPixelRatio() },
      uRot: { value: 0 },
      uOrbOffset: { value: new THREE.Vector3() },
      uColor: { value: new THREE.Color() },
      uColorHi: { value: new THREE.Color() },
      uRedColor: { value: new THREE.Color() },
      uOpacity: { value: 0.85 },
      uDensity: { value: 1 },
      uFog: { value: 0.0011 },
    };
    const mat = new THREE.ShaderMaterial({ vertexShader: VERT, fragmentShader: FRAG, uniforms, transparent: true, depthWrite: false });
    const points = new THREE.Points(geo, mat);
    points.frustumCulled = false;
    scene.add(points);

    // Nền tối: hoà màu cộng (hạt phát sáng); nền sáng: hoà màu thường, màu đậm hơn.
    const applyTheme = () => {
      const dark = document.documentElement.classList.contains("dark");
      uniforms.uColor.value.copy(tokenColor(el, "--ls-point-lo"));
      uniforms.uColorHi.value.copy(tokenColor(el, "--ls-point-hi"));
      uniforms.uRedColor.value.copy(tokenColor(el, "--tp"));
      mat.blending = dark ? THREE.AdditiveBlending : THREE.NormalBlending;
      uniforms.uOpacity.value = dark ? 0.85 : 1;
      uniforms.uSize.value = dark ? 5 : 6.2; // nền sáng: hạt to hơn để logo không chìm
      mat.needsUpdate = true;
    };
    applyTheme();
    const mo = new MutationObserver(applyTheme);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

    let anchors: THREE.Vector3[] = [];
    const logoReady = sampleLogo().then((pts) => {
      if (!pts.length) return;
      for (let i = 0; i < COUNT; i++) {
        const p = pts[Math.floor(Math.random() * pts.length)];
        const x = p.x + (Math.random() - 0.5) * 0.01;
        const y = p.y + (Math.random() - 0.5) * 0.01;
        orb[i * 3] = x * ORB_SCALE;
        orb[i * 3 + 1] = -y * ORB_SCALE;
        orb[i * 3 + 2] = ((Math.random() - 0.5) * 0.18 + 0.2 * Math.sin(x * 2.2) * Math.cos(y * 1.8)) * ORB_SCALE;
      }
      geo.attributes.aOrb.needsUpdate = true;
      const pick = (score: (x: number, y: number) => number) => {
        let best = 0;
        for (let i = 1; i < COUNT; i++) if (score(orb[i * 3], orb[i * 3 + 1]) > score(orb[best * 3], orb[best * 3 + 1])) best = i;
        return new THREE.Vector3(orb[best * 3], orb[best * 3 + 1], orb[best * 3 + 2]);
      };
      anchors = [pick((x, y) => x + y), pick((x, y) => -x - y)];
    });

    let W = window.innerWidth, H = window.innerHeight;
    const onResize = () => {
      W = window.innerWidth;
      H = window.innerHeight;
      renderer.setSize(W, H);
      camera.aspect = W / H;
      camera.updateProjectionMatrix();
    };
    window.addEventListener("resize", onResize);

    let tilt = { x: 0, y: 0 }, cur = { x: 0, y: 0 };
    const onMove = (e: PointerEvent) => (tilt = { x: e.clientX / W - 0.5, y: e.clientY / H - 0.5 });
    let lastY = window.scrollY, velocity = 0;

    const tmp = new THREE.Vector3();
    const dir = new THREE.Vector3();
    /** Điểm trên mặt phẳng z = 0 nằm ngay sau tâm của phần tử (để hình tụ đúng chỗ khung trống trên trang). */
    const worldAt = (id: string, out: THREE.Vector3) => {
      const r = document.getElementById(id)?.getBoundingClientRect();
      if (!r) return false;
      dir.set(((r.left + r.width / 2) / W) * 2 - 1, -(((r.top + r.height / 2) / H) * 2 - 1), 0.5).unproject(camera).sub(camera.position).normalize();
      out.copy(camera.position).addScaledVector(dir, camera.position.z / -dir.z);
      out.z = 0;
      return true;
    };

    let end = 0;
    const heroOffset = new THREE.Vector3();
    const endOffset = new THREE.Vector3();
    let raf = 0, alive = true, last = performance.now();
    const start = performance.now();
    const frame = (now: number) => {
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      const t = (now - start) / 1000;
      const y = reduce ? 0 : window.scrollY;
      const hp = y / H; // tiến độ theo số màn hình đã cuộn

      // cuối trang: hạt tụ lại thành logo quanh lời mời đăng nhập
      const endRect = document.getElementById(endAnchorId)?.getBoundingClientRect();
      const endTarget = endRect && !reduce ? smooth(H * 1.1, H * 0.62, endRect.top + endRect.height / 2) : 0;
      end += (endTarget - end) * Math.min(1, dt * 4);

      camera.updateMatrixWorld();
      const mixStart = 1 - 0.88 * smooth(0, 0.85, hp);
      uniforms.uMix.value = Math.max(mixStart, end);
      camera.position.z = 600 - 450 * smooth(0, 2.5, hp) * (1 - end);
      uniforms.uDensity.value = Math.max(1 - 0.62 * smooth(0.3, 3, hp), end);
      velocity *= 0.9;
      velocity += reduce ? 0 : y - lastY;
      lastY = y;
      uniforms.uFlow.value += (reduce ? 0 : 18 + velocity * 4) * dt;
      uniforms.uTime.value = reduce ? 0 : t;
      uniforms.uRot.value = reduce ? -0.3 : Math.sin(t / 9) * 0.5;

      // logo nằm đúng khung trống của hero, hoặc của lời mời cuối trang; tan ra giữa màn hình
      if (W > 1024 && worldAt(heroAnchorId, heroOffset)) heroOffset.multiplyScalar(smooth(0.3, 0.85, mixStart));
      else heroOffset.set(0, 120 * smooth(0.3, 0.85, mixStart), 0);
      if (!worldAt(endAnchorId, endOffset)) endOffset.set(0, 0, 0);
      uniforms.uOrbOffset.value.copy(heroOffset).lerp(endOffset, end);

      cur = { x: cur.x + (tilt.x - cur.x) * 0.05, y: cur.y + (tilt.y - cur.y) * 0.05 };
      points.rotation.y = cur.x * 0.25;
      points.rotation.x = cur.y * 0.15;
      renderer.render(scene, camera);

      // chú thích bám theo hai điểm của nút thắt, chỉ ở hero
      const showCallouts = Math.max(0, Math.min(1, (mixStart - 0.8) / 0.15)) * (1 - end);
      [callA.current, callB.current].forEach((c, i) => {
        if (!c) return;
        if (!anchors[i]) return void (c.style.opacity = "0");
        const r = uniforms.uRot.value;
        const v = anchors[i];
        tmp.set(v.x * Math.cos(r) + v.z * Math.sin(r), v.y, -v.x * Math.sin(r) + v.z * Math.cos(r)).add(uniforms.uOrbOffset.value);
        tmp.applyMatrix4(points.matrixWorld).project(camera);
        c.style.transform = `translate3d(${(((tmp.x + 1) / 2) * W).toFixed(1)}px, ${(((1 - tmp.y) / 2) * H).toFixed(1)}px, 0)`;
        c.style.opacity = String(showCallouts);
      });
    };
    const loop = (now: number) => {
      if (!alive) return;
      if (document.visibilityState === "visible") frame(now);
      raf = requestAnimationFrame(loop);
    };

    let cleanupStill: (() => void) | null = null;
    if (reduce) {
      const still = () => frame(performance.now());
      logoReady.then(still);
      window.addEventListener("resize", still);
      const mo2 = new MutationObserver(still);
      mo2.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
      cleanupStill = () => {
        window.removeEventListener("resize", still);
        mo2.disconnect();
      };
    } else {
      window.addEventListener("pointermove", onMove, { passive: true });
      raf = requestAnimationFrame(loop);
    }
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      cleanupStill?.();
      window.removeEventListener("resize", onResize);
      window.removeEventListener("pointermove", onMove);
      mo.disconnect();
      geo.dispose();
      mat.dispose();
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, [heroAnchorId, endAnchorId]);

  return (
    <div ref={host} className="ls-scene" aria-hidden>
      <div ref={callA} className="ls-callout ls-callout--up">
        <span className="ls-callout-k">Alert trên tập dev</span>
        <span className="ls-num">
          69.851<span className="ls-unit">alert</span>
        </span>
      </div>
      <div ref={callB} className="ls-callout ls-callout--down">
        <span className="ls-callout-k">Sau khi gom cụm</span>
        <span className="ls-num">
          5.039<span className="ls-unit">cụm</span>
        </span>
      </div>
    </div>
  );
}
