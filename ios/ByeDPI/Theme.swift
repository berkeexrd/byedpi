import SwiftUI

/// Pure neutral Zinc-950 (shadcn/ui + Vercel + Linear) palette matching desktop & Android.
enum Palette {
    static let canvas = Color(red: 9 / 255, green: 9 / 255, blue: 11 / 255)
    static let card = Color(red: 17 / 255, green: 17 / 255, blue: 20 / 255)
    static let track = Color(red: 12 / 255, green: 12 / 255, blue: 15 / 255)
    static let elevated = Color(red: 28 / 255, green: 28 / 255, blue: 34 / 255)
    static let border = Color(red: 34 / 255, green: 34 / 255, blue: 40 / 255)
    static let borderStrong = Color(red: 52 / 255, green: 52 / 255, blue: 62 / 255)
    static let hairline = Color(red: 28 / 255, green: 28 / 255, blue: 34 / 255)

    static let textPrimary = Color(red: 250 / 255, green: 250 / 255, blue: 250 / 255)
    static let textSecondary = Color(red: 161 / 255, green: 161 / 255, blue: 170 / 255)
    static let textMuted = Color(red: 113 / 255, green: 113 / 255, blue: 122 / 255)

    static let emerald = Color(red: 34 / 255, green: 197 / 255, blue: 94 / 255)
    static let emeraldText = Color(red: 74 / 255, green: 222 / 255, blue: 128 / 255)
    static let emeraldSoft = Color(red: 12 / 255, green: 36 / 255, blue: 22 / 255)

    static let dangerText = Color(red: 248 / 255, green: 113 / 255, blue: 113 / 255)
    static let dangerSoft = Color(red: 42 / 255, green: 18 / 255, blue: 22 / 255)
}

struct ShadcnCard<Content: View>: View {
    let content: Content
    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.card)
        .overlay(
            RoundedRectangle(cornerRadius: 12)
                .stroke(Palette.border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}

struct HairlineDivider: View {
    var body: some View {
        Rectangle()
            .fill(Palette.hairline)
            .frame(height: 1)
            .padding(.vertical, 10)
    }
}

struct KpiCard: View {
    let label: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.system(size: 11.5, weight: .regular))
                .foregroundColor(Palette.textMuted)
            Text(value)
                .font(.system(size: 19, weight: .semibold))
                .foregroundColor(Palette.textPrimary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Palette.card)
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .stroke(Palette.border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

struct SegmentedBar<T: Hashable>: View {
    let items: [(T, String)]
    @Binding var selection: T
    var onChange: ((T) -> Void)? = nil

    var body: some View {
        HStack(spacing: 3) {
            ForEach(items, id: \.0) { value, label in
                let selected = selection == value
                Button {
                    if selection != value {
                        selection = value
                        onChange?(value)
                    }
                } label: {
                    Text(label)
                        .font(.system(size: 12, weight: selected ? .medium : .regular))
                        .foregroundColor(selected ? Palette.textPrimary : Palette.textMuted)
                        .lineLimit(1)
                        .minimumScaleFactor(0.85)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                        .background(selected ? Palette.elevated : Color.clear)
                        .overlay(
                            RoundedRectangle(cornerRadius: 6)
                                .stroke(selected ? Palette.borderStrong : Color.clear, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 6))
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(Palette.track)
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .stroke(Palette.border, lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

struct ChoiceChip: View {
    let label: String
    let selected: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(label)
                .font(.system(size: 12, weight: selected ? .semibold : .regular))
                .foregroundColor(selected ? Palette.canvas : Palette.textSecondary)
                .padding(.horizontal, 11)
                .padding(.vertical, 7)
                .background(selected ? Palette.textPrimary : Palette.elevated)
                .overlay(
                    RoundedRectangle(cornerRadius: 7)
                        .stroke(selected ? Palette.textPrimary : Palette.border, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 7))
        }
        .buttonStyle(.plain)
    }
}

struct StatusTag: View {
    let text: String
    let fg: Color
    let bg: Color

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .foregroundColor(fg)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(bg)
            .clipShape(RoundedRectangle(cornerRadius: 5))
    }
}

struct SectionHeader: View {
    let title: String
    var body: some View {
        Text(title)
            .font(.system(size: 11, weight: .semibold))
            .foregroundColor(Palette.textMuted)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.bottom, 6)
    }
}
