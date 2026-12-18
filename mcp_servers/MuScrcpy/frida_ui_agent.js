/**
 * Frida 16 & Frida 17 arm64e PAC-Safe iOS Reverse-Engineering UI Inspector & Interactor
 * Designed for Roothide, Rootless, and Rootful jailbroken iOS devices (including iPhone 13 Pro arm64e).
 *
 * Capabilities:
 *   - Runs all UIKit queries strictly on ObjC.mainQueue (no background-thread UIKit crashes)
 *   - Returns foreground topViewController + module + static IDA address
 *   - Enumerates interactive UIControls with `targetClass`, `actionSelector`, `module`, and `idaAddr`
 *   - Flags sensitive inputs/buttons (password, OTP, CAPTCHA, payment, delete) for Human Checkpoint
 *   - Performs UIControl / gesture / table cell taps & text entry without needing WDA/Xcode
 *   - Captures crisp PNG window screenshots directly via UIKit when system screenshot tools are unavailable
 */
"use strict";

const MH_MAGIC_64 = 0xfeedfacf;
const MH_EXECUTE = 0x2;
const MH_DYLIB = 0x6;
const LC_SEGMENT_64 = 0x19;
const PAGEZERO_BASE = ptr("0x100000000");

const SENSITIVE_KEYWORDS = [
  "password",
  "passcode",
  "otp",
  "captcha",
  "verify code",
  "sms code",
  "payment",
  "pay now",
  "checkout",
  "purchase",
  "delete account",
  "face id",
  "touch id",
  "密码",
  "验证码",
  "支付",
  "付款",
  "购买",
  "注销",
  "删除账号",
  "人脸识别",
  "指纹",
];

function stripPtr(p) {
  if (!p || p.isNull()) return p;
  return typeof p.strip === "function" ? p.strip() : p;
}

function resolveTextBase(mod) {
  if (!mod) return ptr(0);
  const isMain = !mod.path.includes("/Frameworks/") && !mod.path.includes("/PlugIns/");
  const fallback = isMain ? PAGEZERO_BASE : ptr(0);
  try {
    const base = mod.base;
    if (base.readU32() !== MH_MAGIC_64) return fallback;
    const filetype = base.add(12).readU32();
    const ncmds = base.add(16).readU32();
    const sizeofcmds = base.add(20).readU32();
    let pos = 32;
    const end = 32 + Math.min(sizeofcmds, 0x40000);
    for (let i = 0; i < Math.min(ncmds, 2048) && pos + 8 <= end; i++) {
      const cmd = base.add(pos).readU32();
      const cmdsize = base.add(pos + 4).readU32();
      if (cmdsize < 8 || pos + cmdsize > end) break;
      if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
        try {
          if (base.add(pos + 8).readCString() === "__TEXT") {
            if (typeof base.add(pos + 24).readU64 === "function") {
              return ptr(base.add(pos + 24).readU64().toString());
            }
            return base.add(pos + 24).readPointer();
          }
        } catch (_e) {}
      }
      pos += cmdsize;
    }
    if (filetype === MH_DYLIB) return ptr(0);
    if (filetype === MH_EXECUTE) return PAGEZERO_BASE;
  } catch (_e) {}
  return fallback;
}

function addrToStaticInfo(rawPtr) {
  if (!rawPtr || rawPtr.isNull()) return { module: null, offset: null, idaAddr: null };
  const clean = stripPtr(rawPtr);
  const mod = Process.findModuleByAddress(clean);
  if (!mod) return { module: null, offset: null, idaAddr: clean.toString() };
  const offset = clean.sub(mod.base);
  const textBase = resolveTextBase(mod);
  return {
    module: mod.name,
    offset: offset.toString(),
    idaAddr: textBase.add(offset).toString(),
  };
}

function detectJailbreakEnvironment() {
  try {
    const mods = Process.enumerateModules();
    for (let i = 0; i < mods.length; i++) {
      const p = mods[i].path || "";
      if (p.includes(".jbroot-") || p.toLowerCase().includes("roothide")) return "roothide";
      if (p.startsWith("/var/jb/")) return "rootless";
      if (p.includes("/Library/MobileSubstrate/")) return "rootful";
    }
  } catch (_e) {}
  return "hidden_or_stock";
}

function safeStr(obj) {
  if (!obj) return "";
  try {
    if (typeof obj.isNull === "function" && obj.isNull()) return "";
    return String(obj.toString()).trim();
  } catch (_e) {
    return "";
  }
}

function isSensitiveLabel(text, isSecure) {
  if (isSecure) return true;
  const low = (text || "").toLowerCase();
  if (!low) return false;
  for (let i = 0; i < SENSITIVE_KEYWORDS.length; i++) {
    if (low.includes(SENSITIVE_KEYWORDS[i])) return true;
  }
  return false;
}

function runOnMainQueue(fn) {
  return new Promise((resolve, reject) => {
    if (typeof ObjC === "undefined" || !ObjC.available) {
      reject(new Error("ObjC runtime unavailable"));
      return;
    }
    if (typeof ObjC.schedule === "function" && ObjC.mainQueue) {
      ObjC.schedule(ObjC.mainQueue, () => {
        try {
          resolve(fn());
        } catch (err) {
          reject(err);
        }
      });
    } else {
      try {
        resolve(fn());
      } catch (err) {
        reject(err);
      }
    }
  });
}

function getKeyWindow() {
  const UIApplication = ObjC.classes.UIApplication;
  if (!UIApplication) return null;
  const app = UIApplication.sharedApplication();
  if (!app) return null;

  try {
    if (app.respondsToSelector_(ObjC.selector("connectedScenes"))) {
      const scenes = app.connectedScenes().allObjects();
      const sCount = scenes.count().valueOf();
      for (let i = 0; i < sCount; i++) {
        const scene = scenes.objectAtIndex_(i);
        if (scene.respondsToSelector_(ObjC.selector("windows"))) {
          const wins = scene.windows();
          const wCount = wins.count().valueOf();
          for (let j = 0; j < wCount; j++) {
            const w = wins.objectAtIndex_(j);
            if (w.isKeyWindow && w.isKeyWindow()) return w;
          }
          if (wCount > 0) return wins.objectAtIndex_(0);
        }
      }
    }
  } catch (_e) {}

  try {
    const kw = app.keyWindow();
    if (kw && !kw.isNull()) return kw;
  } catch (_e) {}

  try {
    const wins = app.windows();
    if (wins && wins.count().valueOf() > 0) return wins.objectAtIndex_(0);
  } catch (_e) {}
  return null;
}

function findTopViewController(vc, depth) {
  if (!vc || depth > 20) return vc;
  try {
    const presented = vc.presentedViewController();
    if (presented && !presented.isNull()) return findTopViewController(presented, depth + 1);
  } catch (_e) {}
  try {
    if (vc.respondsToSelector_(ObjC.selector("selectedViewController"))) {
      const sel = vc.selectedViewController();
      if (sel && !sel.isNull()) return findTopViewController(sel, depth + 1);
    }
  } catch (_e) {}
  try {
    if (vc.respondsToSelector_(ObjC.selector("topViewController"))) {
      const top = vc.topViewController();
      if (top && !top.isNull()) return findTopViewController(top, depth + 1);
    }
  } catch (_e) {}
  return vc;
}

function extractControlTargets(view) {
  const results = [];
  const UIControl = ObjC.classes.UIControl;
  if (UIControl && view.isKindOfClass_(UIControl)) {
    try {
      const targetsSet = view.allTargets();
      if (targetsSet) {
        const targets = targetsSet.allObjects();
        const tCount = targets.count().valueOf();
        const eventsMask = view.allControlEvents ? view.allControlEvents().valueOf() : 1 << 6;
        for (let i = 0; i < Math.min(tCount, 6); i++) {
          const t = targets.objectAtIndex_(i);
          const tClsName = t.$className || safeStr(t.class());
          let actions = null;
          try {
            actions = view.actionsForTarget_forControlEvent_(t, eventsMask || 1 << 6);
          } catch (_e) {}
          if (actions) {
            const aCount = actions.count().valueOf();
            for (let j = 0; j < Math.min(aCount, 6); j++) {
              const selStr = safeStr(actions.objectAtIndex_(j));
              const clsObj = ObjC.classes[tClsName];
              const imp = clsObj && clsObj[`- ${selStr}`] ? clsObj[`- ${selStr}`].implementation : null;
              const staticInfo = addrToStaticInfo(imp);
              results.push({
                targetClass: tClsName,
                selector: selStr,
                module: staticInfo.module,
                offset: staticInfo.offset,
                idaAddr: staticInfo.idaAddr,
              });
            }
          }
        }
      }
    } catch (_e) {}
  }

  try {
    const gestures = view.gestureRecognizers();
    if (gestures) {
      const gCount = gestures.count().valueOf();
      for (let i = 0; i < Math.min(gCount, 4); i++) {
        const g = gestures.objectAtIndex_(i);
        const gCls = g.$className || "";
        if (gCls.includes("Tap")) {
          results.push({
            targetClass: gCls,
            selector: "<gestureRecognizer>",
            module: null,
            offset: null,
            idaAddr: null,
          });
        }
      }
    }
  } catch (_e) {}
  return results;
}

function extractElementText(view) {
  const parts = [];
  for (const getter of ["currentTitle", "text", "placeholder"]) {
    try {
      if (view.respondsToSelector_(ObjC.selector(getter))) {
        const val = safeStr(view[getter]());
        if (val && !parts.includes(val)) parts.push(val);
      }
    } catch (_e) {}
  }
  return parts.join(" | ").slice(0, 120);
}

function collectElements(rootView, maxElements, maxDepth) {
  const items = [];
  const viewRefs = [];
  const UIControl = ObjC.classes.UIControl;
  const UITextField = ObjC.classes.UITextField;
  const UITextView = ObjC.classes.UITextView;
  const UILabel = ObjC.classes.UILabel;
  const UITableViewCell = ObjC.classes.UITableViewCell;
  const UICollectionViewCell = ObjC.classes.UICollectionViewCell;

  function walk(view, depth) {
    if (!view || depth > maxDepth || items.length >= maxElements) return;
    try {
      if (view.isHidden && view.isHidden()) return;
      if (view.alpha && view.alpha() < 0.05) return;
    } catch (_e) {}

    let frame = { x: 0, y: 0, w: 0, h: 0, cx: 0, cy: 0 };
    try {
      const rect = view.convertRect_toView_(view.bounds(), NULL);
      const x = Math.round(rect[0][0]);
      const y = Math.round(rect[0][1]);
      const w = Math.round(rect[1][0]);
      const h = Math.round(rect[1][1]);
      frame = { x, y, w, h, cx: Math.round(x + w / 2), cy: Math.round(y + h / 2) };
    } catch (_e) {}

    const clsName = view.$className || "";
    const text = extractElementText(view);
    let aLabel = "";
    let aId = "";
    try {
      aLabel = safeStr(view.accessibilityLabel());
    } catch (_e) {}
    try {
      aId = safeStr(view.accessibilityIdentifier());
    } catch (_e) {}

    let isSecure = false;
    try {
      if (view.respondsToSelector_(ObjC.selector("isSecureTextEntry"))) {
        isSecure = Boolean(view.isSecureTextEntry());
      }
    } catch (_e) {}

    const isControl = Boolean(UIControl && view.isKindOfClass_(UIControl));
    const isInput = Boolean((UITextField && view.isKindOfClass_(UITextField)) || (UITextView && view.isKindOfClass_(UITextView)));
    const isCell = Boolean(
      (UITableViewCell && view.isKindOfClass_(UITableViewCell)) ||
        (UICollectionViewCell && view.isKindOfClass_(UICollectionViewCell))
    );
    const isLabel = Boolean(UILabel && view.isKindOfClass_(UILabel));
    const targets = isControl || isCell ? extractControlTargets(view) : [];
    const interactive = isControl || isInput || isCell || targets.length > 0;

    if ((interactive || (isLabel && (text || aLabel))) && frame.w > 0 && frame.h > 0) {
      const combinedLabel = [text, aLabel, aId].filter(Boolean).join(" ");
      items.push({
        index: items.length,
        className: clsName,
        interactive,
        isInput,
        isSecure,
        sensitive: isSensitiveLabel(combinedLabel, isSecure),
        text,
        accessibilityLabel: aLabel,
        accessibilityIdentifier: aId,
        frame,
        targets,
      });
      viewRefs.push(view);
    }

    try {
      const subs = view.subviews();
      if (subs) {
        const sCount = subs.count().valueOf();
        for (let i = 0; i < sCount && items.length < maxElements; i++) {
          walk(subs.objectAtIndex_(i), depth + 1);
        }
      }
    } catch (_e) {}
  }

  walk(rootView, 0);
  return { items, viewRefs };
}

function inspectScreenSync(options) {
  const opts = options || {};
  const maxElements = Math.min(Number(opts.maxElements || 80), 200);
  const maxDepth = Math.min(Number(opts.maxDepth || 24), 40);
  const NSBundle = ObjC.classes.NSBundle;
  const bundleId = NSBundle ? safeStr(NSBundle.mainBundle().bundleIdentifier()) : "";

  const win = getKeyWindow();
  if (!win) {
    return {
      ok: false,
      error: "No active UIWindow found (app may be backgrounded or early-spawned)",
      bundleId,
      pid: Process.id,
      arch: Process.arch,
      jbEnvironment: detectJailbreakEnvironment(),
    };
  }

  let topVcInfo = null;
  try {
    const rootVc = win.rootViewController();
    const topVc = findTopViewController(rootVc, 0);
    if (topVc) {
      const vcCls = topVc.$className || safeStr(topVc.class());
      const clsObj = ObjC.classes[vcCls];
      const imp =
        (clsObj && clsObj["- viewDidLoad"] && clsObj["- viewDidLoad"].implementation) ||
        (clsObj && clsObj["- viewWillAppear:"] && clsObj["- viewWillAppear:"].implementation) ||
        null;
      const staticInfo = addrToStaticInfo(imp);
      topVcInfo = {
        className: vcCls,
        title: safeStr(topVc.title && topVc.title()),
        module: staticInfo.module,
        offset: staticInfo.offset,
        idaAddr: staticInfo.idaAddr,
      };
    }
  } catch (_e) {}

  let screenBounds = { width: 0, height: 0, scale: 3 };
  try {
    const UIScreen = ObjC.classes.UIScreen;
    if (UIScreen) {
      const ms = UIScreen.mainScreen();
      const b = ms.bounds();
      screenBounds = {
        width: Math.round(b[1][0]),
        height: Math.round(b[1][1]),
        scale: Number(ms.scale ? ms.scale() : 3),
      };
    }
  } catch (_e) {}

  const collected = collectElements(win, maxElements, maxDepth);
  return {
    ok: true,
    bundleId,
    pid: Process.id,
    arch: Process.arch,
    jbEnvironment: detectJailbreakEnvironment(),
    screen: screenBounds,
    topViewController: topVcInfo,
    elementCount: collected.items.length,
    elements: collected.items,
  };
}

function matchElement(collected, query) {
  const q = query || {};
  if (typeof q.index === "number" && q.index >= 0 && q.index < collected.items.length) {
    return { meta: collected.items[q.index], view: collected.viewRefs[q.index] };
  }
  const aid = (q.accessibilityId || "").trim().toLowerCase();
  const text = (q.text || "").trim().toLowerCase();
  const sel = (q.selector || "").trim().toLowerCase();

  for (let i = 0; i < collected.items.length; i++) {
    const it = collected.items[i];
    if (aid && it.accessibilityIdentifier.toLowerCase() === aid) {
      return { meta: it, view: collected.viewRefs[i] };
    }
    if (text && (it.text.toLowerCase().includes(text) || it.accessibilityLabel.toLowerCase().includes(text))) {
      return { meta: it, view: collected.viewRefs[i] };
    }
    if (sel && it.targets.some((t) => (t.selector || "").toLowerCase().includes(sel))) {
      return { meta: it, view: collected.viewRefs[i] };
    }
  }
  return null;
}

function tapElementSync(query) {
  const win = getKeyWindow();
  if (!win) return { ok: false, error: "No active UIWindow" };
  const collected = collectElements(win, 160, 28);
  const found = matchElement(collected, query);
  if (!found) {
    return { ok: false, error: "No matching UI element found", fallbackNeeded: true };
  }

  if (found.meta.sensitive && !(query && query.humanConfirmed)) {
    return {
      ok: false,
      requiresHumanCheckpoint: true,
      reason: `Sensitive UI element blocked pending human confirmation: ${found.meta.text || found.meta.accessibilityLabel || found.meta.className}`,
      element: found.meta,
    };
  }

  const UIControl = ObjC.classes.UIControl;
  if (UIControl && found.view.isKindOfClass_(UIControl)) {
    try {
      found.view.sendActionsForControlEvents_(1 << 6); // UIControlEventTouchUpInside
      return { ok: true, method: "UIControl.sendActionsForControlEvents", element: found.meta };
    } catch (err) {
      return {
        ok: false,
        error: `UIControl trigger failed: ${err}`,
        element: found.meta,
        coordinates: { x: found.meta.frame.cx, y: found.meta.frame.cy },
        fallbackNeeded: true,
      };
    }
  }

  return {
    ok: false,
    error: "Matched view is not a direct UIControl; coordinate HID tap fallback recommended",
    element: found.meta,
    coordinates: { x: found.meta.frame.cx, y: found.meta.frame.cy },
    fallbackNeeded: true,
  };
}

function inputTextSync(query, textValue) {
  const win = getKeyWindow();
  if (!win) return { ok: false, error: "No active UIWindow" };
  const collected = collectElements(win, 160, 28);
  const found = matchElement(collected, query);
  if (!found) return { ok: false, error: "Input field not found", fallbackNeeded: true };

  if ((found.meta.sensitive || found.meta.isSecure) && !(query && query.humanConfirmed)) {
    return {
      ok: false,
      requiresHumanCheckpoint: true,
      reason: "Secure or sensitive input field blocked pending human confirmation",
      element: found.meta,
    };
  }

  try {
    found.view.becomeFirstResponder();
    found.view.setText_(String(textValue));
    const UIControl = ObjC.classes.UIControl;
    if (UIControl && found.view.isKindOfClass_(UIControl)) {
      found.view.sendActionsForControlEvents_(1 << 17); // UIControlEventEditingChanged
    }
    return { ok: true, method: "UIKit.setText", element: found.meta };
  } catch (err) {
    return { ok: false, error: `UIKit text input failed: ${err}`, element: found.meta, fallbackNeeded: true };
  }
}

function captureWindowPngBase64Sync() {
  const win = getKeyWindow();
  if (!win) return { ok: false, error: "No active UIWindow" };
  try {
    const UIGraphicsImageRenderer = ObjC.classes.UIGraphicsImageRenderer;
    const UIKit = Process.findModuleByName("UIKitCore") || Process.findModuleByName("UIKit");
    const pngRepAddr = UIKit ? UIKit.findExportByName("UIImagePNGRepresentation") : null;
    if (!UIGraphicsImageRenderer || !pngRepAddr) {
      return { ok: false, error: "UIImagePNGRepresentation unavailable in current process" };
    }
    const UIImagePNGRepresentation = new NativeFunction(pngRepAddr, "pointer", ["pointer"]);
    const bounds = win.bounds();
    const renderer = UIGraphicsImageRenderer.alloc().initWithBounds_(bounds);
    const block = new ObjC.Block({
      retType: "void",
      argTypes: ["object"],
      implementation() {
        win.drawViewHierarchyInRect_afterScreenUpdates_(bounds, true);
      },
    });
    const img = renderer.imageWithActions_(block);
    const dataPtr = UIImagePNGRepresentation(img.handle);
    if (!dataPtr || dataPtr.isNull()) return { ok: false, error: "PNG encoding returned NULL" };
    const nsData = new ObjC.Object(dataPtr);
    const b64 = nsData.base64EncodedStringWithOptions_(0).toString();
    return { ok: true, pngBase64: b64 };
  } catch (err) {
    return { ok: false, error: `UIKit snapshot failed: ${err}` };
  }
}

rpc.exports = {
  inspectScreen(options) {
    return runOnMainQueue(() => inspectScreenSync(options));
  },
  tapElement(query) {
    return runOnMainQueue(() => tapElementSync(query));
  },
  inputText(query, textValue) {
    return runOnMainQueue(() => inputTextSync(query, textValue));
  },
  captureWindowPngBase64() {
    return runOnMainQueue(() => captureWindowPngBase64Sync());
  },
};
