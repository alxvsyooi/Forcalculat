# Добавляет виджет «Курсы валют» (WidgetKit) в проект iOS, созданный командой `npx cap add ios`.
# Запуск из mobile/: ruby add-widget-ios.rb   (нужен gem xcodeproj)
require 'xcodeproj'
require 'fileutils'

dir = File.join(__dir__, 'ios', 'App')
FileUtils.cp_r(File.join(__dir__, 'widgets', 'ios', 'RatesWidget'), dir)

proj = Xcodeproj::Project.open(File.join(dir, 'App.xcodeproj'))
exit 0 if proj.targets.any? { |t| t.name == 'RatesWidget' }
app = proj.targets.find { |t| t.name == 'App' }

widget = proj.new_target(:app_extension, 'RatesWidget', :ios, '16.0', nil, :swift)
group = proj.main_group.new_group('RatesWidget', 'RatesWidget')
widget.add_file_references([group.new_file('RatesWidget.swift')])
group.new_file('Info.plist')

app_version = app.build_configurations.first.build_settings['MARKETING_VERSION'] || '1.0'
app_build = app.build_configurations.first.build_settings['CURRENT_PROJECT_VERSION'] || '1'
widget.build_configurations.each do |c|
  s = c.build_settings
  s['PRODUCT_BUNDLE_IDENTIFIER'] = 'kz.zarplata.app.RatesWidget'
  s['PRODUCT_NAME'] = '$(TARGET_NAME)'
  s['INFOPLIST_FILE'] = 'RatesWidget/Info.plist'
  s['GENERATE_INFOPLIST_FILE'] = 'NO'
  s['SWIFT_VERSION'] = '5.0'
  s['TARGETED_DEVICE_FAMILY'] = '1,2'
  s['IPHONEOS_DEPLOYMENT_TARGET'] = '16.0'
  s['MARKETING_VERSION'] = app_version
  s['CURRENT_PROJECT_VERSION'] = app_build
  s['SKIP_INSTALL'] = 'YES'
  s['APPLICATION_EXTENSION_API_ONLY'] = 'YES'
  s['LD_RUNPATH_SEARCH_PATHS'] = ['$(inherited)', '@executable_path/Frameworks', '@executable_path/../../Frameworks']
end
widget.add_system_framework('WidgetKit')
widget.add_system_framework('SwiftUI')

# виджет собирается вместе с приложением и кладётся внутрь App.app/PlugIns
app.add_dependency(widget)
embed = app.new_copy_files_build_phase('Embed Foundation Extensions')
embed.symbol_dst_subfolder_spec = :plug_ins
embed.add_file_reference(widget.product_reference).settings = { 'ATTRIBUTES' => ['RemoveHeadersOnCopy'] }

proj.save
puts 'Виджет iOS добавлен'
