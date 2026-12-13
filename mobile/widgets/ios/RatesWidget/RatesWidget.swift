// Виджет «Курсы валют» для iPhone: курс Нацбанка РК с нашего сервера.
import WidgetKit
import SwiftUI
import UIKit

private let api = URL(string: "https://zarplata-production-0275.up.railway.app/api/rates")!
struct Cur: Identifiable { let id: String; let sign: String }
private let codes = [Cur(id: "USD", sign: "$"), Cur(id: "EUR", sign: "€"), Cur(id: "RUB", sign: "₽"), Cur(id: "CNY", sign: "¥")]

struct Rate: Codable { let kzt: Double; let change: Double }
struct RatesResp: Codable { let date: String; let rates: [String: Rate] }

struct RatesEntry: TimelineEntry {
    let date: Date
    let data: RatesResp?
}

struct Provider: TimelineProvider {
    func placeholder(in context: Context) -> RatesEntry {
        RatesEntry(date: Date(), data: RatesResp(date: "", rates: ["USD": Rate(kzt: 470, change: 1), "EUR": Rate(kzt: 510, change: -1), "RUB": Rate(kzt: 5.5, change: 0.02), "CNY": Rate(kzt: 65, change: 0.1)]))
    }
    func getSnapshot(in context: Context, completion: @escaping (RatesEntry) -> Void) {
        load { completion(RatesEntry(date: Date(), data: $0)) }
    }
    func getTimeline(in context: Context, completion: @escaping (Timeline<RatesEntry>) -> Void) {
        load { data in
            let next = Calendar.current.date(byAdding: .hour, value: 1, to: Date())!
            completion(Timeline(entries: [RatesEntry(date: Date(), data: data)], policy: .after(next)))
        }
    }
    // берём с сервера; нет связи — последние сохранённые
    private func load(_ done: @escaping (RatesResp?) -> Void) {
        var req = URLRequest(url: api); req.timeoutInterval = 10
        URLSession.shared.dataTask(with: req) { body, _, _ in
            if let body = body, let r = try? JSONDecoder().decode(RatesResp.self, from: body) {
                UserDefaults.standard.set(body, forKey: "rates")
                done(r)
            } else if let old = UserDefaults.standard.data(forKey: "rates") {
                done(try? JSONDecoder().decode(RatesResp.self, from: old))
            } else { done(nil) }
        }.resume()
    }
}

func fmt(_ v: Double) -> String {
    let f = NumberFormatter()
    f.locale = Locale(identifier: "ru_RU"); f.numberStyle = .decimal
    f.minimumFractionDigits = v < 1 ? 4 : 2; f.maximumFractionDigits = v < 1 ? 4 : 2
    return f.string(from: NSNumber(value: v)) ?? String(v)
}

struct RatesView: View {
    let entry: RatesEntry
    @Environment(\.widgetFamily) var family
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(entry.data.map { "Курс НБ РК · " + $0.date } ?? "Курсы: нет связи")
                .font(.caption2).foregroundColor(.secondary).lineLimit(1)
            ForEach(Array(codes.prefix(family == .systemSmall ? 3 : 4))) { c in
                let code = c.id, sign = c.sign
                HStack(spacing: 4) {
                    Text(sign + " " + code).font(.caption).foregroundColor(.secondary)
                    Spacer(minLength: 2)
                    if let r = entry.data?.rates[code] {
                        Text(fmt(r.kzt) + " ₸").font(.system(.subheadline, design: .rounded)).bold().lineLimit(1).minimumScaleFactor(0.7)
                        if family != .systemSmall {
                            let up = r.change > 0.00005, down = r.change < -0.00005
                            Text(up ? "▲ " + fmt(r.change) : down ? "▼ " + fmt(-r.change) : "•")
                                .font(.caption2).foregroundColor(up ? .green : down ? .red : .secondary)
                        }
                    } else { Text("—") }
                }
            }
            Spacer(minLength: 0)
        }
        .widgetBackground()
    }
}

extension View {
    @ViewBuilder func widgetBackground() -> some View {
        if #available(iOS 17.0, *) { containerBackground(.fill.tertiary, for: .widget) } else { padding().background(Color(UIColor.systemBackground)) }
    }
}

@main
struct RatesWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "RatesWidget", provider: Provider()) { RatesView(entry: $0) }
            .configurationDisplayName("Курсы валют")
            .description("Курс Нацбанка РК: доллар, евро, рубль, юань")
            .supportedFamilies([.systemSmall, .systemMedium])
    }
}
