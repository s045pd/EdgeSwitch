import SwiftUI

/// Presentation only. None of these components own network or system state.
enum Graphite {
    static let background = Color(red:0.125,green:0.145,blue:0.165)
    static let surface = Color(red:0.153,green:0.176,blue:0.203)
    static let elevated = Color(red:0.188,green:0.212,blue:0.243)
    static let line = Color.white.opacity(0.08)
    static let text = Color(red:0.94,green:0.95,blue:0.97)
    static let secondary = Color(red:0.64,green:0.67,blue:0.72)
    static let blue = Color(red:0.13,green:0.51,blue:1)
    static let green = Color(red:0.28,green:0.86,blue:0.38)
    static let amber = Color(red:1,green:0.73,blue:0.31)
}

/// Compact dimensions are native points, not a scale transform; hit targets and text remain real controls.
enum GraphiteMetrics {
    // User-requested +40% in both dimensions from the 380×300 / 210 pt revision.
    static func scaled(_ value:CGFloat) -> CGFloat { value * 1.4 }
    static let mainWidth:CGFloat = 532
    static let mainHeight:CGFloat = 420
    static let mainMinWidth:CGFloat = 532
    // SwiftUI adds 32 pt of native titlebar to its minimum content fitting height.
    static let mainMinHeight:CGFloat = 388
    static let menuWidth:CGFloat = 294
    static let cornerRadius:CGFloat = 8.4
}

struct GraphitePanel:ViewModifier {
    var highlighted = false
    func body(content:Content) -> some View {
        content
            .background(highlighted ? Graphite.elevated : Graphite.surface,in:RoundedRectangle(cornerRadius:GraphiteMetrics.cornerRadius))
            .overlay(RoundedRectangle(cornerRadius:GraphiteMetrics.cornerRadius).strokeBorder(Graphite.line,lineWidth:1))
    }
}

extension View {
    func graphitePanel(highlighted:Bool = false) -> some View { modifier(GraphitePanel(highlighted:highlighted)) }
    func graphiteAppearance() -> some View {
        foregroundStyle(Graphite.text).tint(Graphite.blue).preferredColorScheme(.dark)
    }
}

struct GraphiteButtonStyle:ButtonStyle {
    var prominent = false
    var compact = false
    func makeBody(configuration:Configuration) -> some View {
        GraphiteButtonBody(configuration:configuration,prominent:prominent,compact:compact)
    }
}

private struct GraphiteButtonBody:View {
    @Environment(\.isEnabled) private var enabled
    let configuration:ButtonStyle.Configuration
    let prominent:Bool
    let compact:Bool
    @State private var hovered = false
    var body:some View {
        configuration.label
            .font(.system(size:compact ? 12 : 13,weight:prominent ? .semibold : .medium))
            .foregroundStyle(enabled ? (prominent ? Color.white : Graphite.text) : Graphite.secondary)
            .padding(.horizontal,compact ? 10 : 12).padding(.vertical,compact ? 6 : 8)
            .background(background,in:RoundedRectangle(cornerRadius:7))
            .overlay(RoundedRectangle(cornerRadius:7).strokeBorder(prominent ? Color.clear : Graphite.line,lineWidth:1))
            .opacity(enabled ? 1 : 0.5)
            .contentShape(RoundedRectangle(cornerRadius:7))
            .onHover { hovered = $0 }
            .animation(.easeOut(duration:0.12),value:hovered)
    }
    private var background:Color {
        if prominent { return Graphite.blue.opacity(configuration.isPressed ? 0.7 : 1) }
        return hovered || configuration.isPressed ? Graphite.elevated : Graphite.surface
    }
}

struct GraphiteIconButtonStyle:ButtonStyle {
    func makeBody(configuration:Configuration) -> some View {
        configuration.label.font(.system(size:GraphiteMetrics.scaled(12))).frame(width:GraphiteMetrics.scaled(22),height:GraphiteMetrics.scaled(22))
            .contentShape(RoundedRectangle(cornerRadius:6))
            .background(configuration.isPressed ? Graphite.elevated : Color.clear,in:RoundedRectangle(cornerRadius:6))
    }
}

struct GraphiteMenuAction:View {
    let title:String
    let symbol:String
    let action:() -> Void
    var busy = false
    var body:some View {
        Button(action:action) {
            HStack(spacing:GraphiteMetrics.scaled(7)) {
                Image(systemName:symbol).font(.system(size:GraphiteMetrics.scaled(12),weight:.regular)).frame(width:GraphiteMetrics.scaled(15))
                Text(title).font(.system(size:GraphiteMetrics.scaled(11)))
                Spacer()
                if busy { ProgressView().controlSize(.small) }
                else { Image(systemName:"chevron.right").font(.system(size:GraphiteMetrics.scaled(10),weight:.semibold)).foregroundStyle(Graphite.secondary) }
            }.padding(.horizontal,GraphiteMetrics.scaled(8)).frame(height:GraphiteMetrics.scaled(22)).contentShape(Rectangle())
        }.buttonStyle(GraphiteMenuActionStyle())
    }
}

private struct GraphiteMenuActionStyle:ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration:Configuration) -> some View {
        configuration.label.background(configuration.isPressed ? Graphite.elevated : Color.clear).opacity(enabled ? 1 : 0.4)
    }
}

struct GraphiteDivider:View {
    var body:some View { Rectangle().fill(Graphite.line).frame(height:1).accessibilityHidden(true) }
}

struct GraphiteRouteButtonStyle:ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    let prominent:Bool
    var visible = true
    var width:CGFloat = GraphiteMetrics.scaled(44)
    func makeBody(configuration:Configuration) -> some View {
        configuration.label.font(.system(size:GraphiteMetrics.scaled(10.5),weight:.medium)).frame(width:width,height:GraphiteMetrics.scaled(22))
            .foregroundStyle(prominent ? Color.white : (visible ? Graphite.text : Graphite.secondary))
            .background(prominent ? Graphite.blue.opacity(configuration.isPressed ? 0.75 : 1) : (visible ? Graphite.elevated : Color.clear),in:RoundedRectangle(cornerRadius:6))
            .opacity(enabled ? 1 : 0.4).contentShape(RoundedRectangle(cornerRadius:6))
    }
}
