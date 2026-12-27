import CoreGraphics
import Foundation

struct ScannerViewfinderLayout: Equatable, Sendable {
    let boxRect: CGRect
    let cornerArmLength: CGFloat
    let captionTopY: CGFloat
}

func resolveScannerPreviewAspect(
    displayWidth: Int32,
    displayHeight: Int32,
    rotation90: Int
) -> CGFloat {
    if displayWidth > 0 && displayHeight > 0 {
        let raw = CGFloat(displayWidth) / CGFloat(displayHeight)
        return min(2.8, max(0.35, raw))
    }
    let normalized = ((rotation90 % 4) + 4) % 4
    return (normalized % 2) == 1 ? (9.0 / 16.0) : (16.0 / 9.0)
}

func computeScannerViewfinderLayout(containerSize: CGSize) -> ScannerViewfinderLayout {
    let width = max(0, containerSize.width)
    let height = max(0, containerSize.height)
    let side = min(width * 0.64, 244.0)
    let left = (width - side) * 0.5
    let top = max(0, (height - side) * 0.5 - 24.0)
    let rect = CGRect(x: left, y: top, width: side, height: side)
    return ScannerViewfinderLayout(
        boxRect: rect,
        cornerArmLength: min(20.0, side * 0.5),
        captionTopY: rect.maxY + 22.0
    )
}

func computeScannerPreviewTransform(rotation90: Int, mirrorH: Bool) -> CGAffineTransform {
    let normalized = ((rotation90 % 4) + 4) % 4
    let rotation: CGAffineTransform = switch normalized {
    case 0:
        .identity
    case 1:
        CGAffineTransform(a: 0, b: 1, c: -1, d: 0, tx: 0, ty: 0)
    case 2:
        CGAffineTransform(a: -1, b: 0, c: 0, d: -1, tx: 0, ty: 0)
    default:
        CGAffineTransform(a: 0, b: -1, c: 1, d: 0, tx: 0, ty: 0)
    }
    return mirrorH ? rotation.concatenating(CGAffineTransform(scaleX: -1, y: 1)) : rotation
}

func computeScannerPreviewLayerBounds(containerSize: CGSize, rotation90: Int) -> CGRect {
    let width = max(0, containerSize.width)
    let height = max(0, containerSize.height)
    let normalized = ((rotation90 % 4) + 4) % 4
    if (normalized % 2) == 1 {
        return CGRect(x: 0, y: 0, width: height, height: width)
    }
    return CGRect(x: 0, y: 0, width: width, height: height)
}

func shouldTriggerScannerEdgeSwipeBack(
    startX: CGFloat,
    translationWidth: CGFloat,
    translationHeight: CGFloat,
    predictedEndWidth: CGFloat
) -> Bool {
    guard startX.isFinite,
          translationWidth.isFinite,
          translationHeight.isFinite,
          predictedEndWidth.isFinite
    else {
        return false
    }
    guard startX <= 36.0 else { return false }
    guard translationWidth > 0 else { return false }
    guard translationWidth > abs(translationHeight) * 1.5 else { return false }
    return translationWidth >= 64.0 || (translationWidth >= 32.0 && predictedEndWidth >= 110.0)
}
