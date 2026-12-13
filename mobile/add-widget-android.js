// Добавляет виджет «Курсы валют» в проект Android, созданный командой `npx cap add android`.
const fs = require("fs");
const path = require("path");
const src = path.join(__dirname, "widgets", "android");
const main = path.join(__dirname, "android", "app", "src", "main");

const javaDir = path.join(main, "java", "kz", "zarplata", "app");
fs.mkdirSync(javaDir, { recursive: true });
fs.copyFileSync(path.join(src, "RatesWidget.java"), path.join(javaDir, "RatesWidget.java"));
for (const dir of ["layout", "xml", "drawable"]) {
  fs.mkdirSync(path.join(main, "res", dir), { recursive: true });
  for (const f of fs.readdirSync(path.join(src, "res", dir))) fs.copyFileSync(path.join(src, "res", dir, f), path.join(main, "res", dir, f));
}

const manifest = path.join(main, "AndroidManifest.xml");
let xml = fs.readFileSync(manifest, "utf8");
if (!xml.includes(".RatesWidget")) {
  xml = xml.replace("</application>", `    <receiver android:name=".RatesWidget" android:exported="false" android:label="Курсы валют">
            <intent-filter>
                <action android:name="android.appwidget.action.APPWIDGET_UPDATE" />
            </intent-filter>
            <meta-data android:name="android.appwidget.provider" android:resource="@xml/rates_widget_info" />
        </receiver>
    </application>`);
  fs.writeFileSync(manifest, xml);
}
console.log("Виджет Android добавлен");
