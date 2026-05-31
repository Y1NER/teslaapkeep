#include <Arduino.h>
#include <SPI.h>
#include <mcp2515.h>
#include "driver/twai.h"
#include <math.h> 
#include <esp_sleep.h> 
#include <WiFi.h>
#include <WiFiUdp.h>
#include <ESPAsyncWebServer.h>
#include "esp_idf_version.h" 
#include "esp_netif.h"
#include <vector>
#include <Preferences.h> 
#include <Update.h>

// ==========================================
// 1. 硬件引擎定义
// ==========================================
#define SPI_MOSI 11
#define SPI_MISO 13
#define SPI_SCK  12
#define CAN_B_CS 10 
MCP2515 can_mcp2515(CAN_B_CS);

#define TWAI_TX_PIN 7
#define TWAI_RX_PIN 6

// ==========================================
// 2. 全局状态变量与记忆
// ==========================================
Preferences preferences;
const String FIRMWARE_VERSION = "3.68"; // 🌟 版本号

// 🌐 动态网络雷达系统全局变量
String web_ap_ssid  = "Tesla-FSD";      // 板子自身 WiFi 名字（默认值）
String web_ap_pass  = "123456789";      // 板子自身 WiFi 密码（默认值）
String web_sta_ssid = "GL-MIFI-e33";    // 中转 WiFi 名字
String web_sta_pass = "goodlife";       // 中转 WiFi 密码

volatile bool current_ota_status = false;   
volatile bool ota_needs_reboot = false; 
volatile bool is_fsd_engaged = false;          
volatile bool can_b_status = false;     
volatile char currentGear = 'N';               
volatile uint8_t current_smart_offset_pct = 0;
volatile uint8_t current_detected_limit = 0;   
volatile uint32_t can_rx_count = 0;
volatile float current_vehicle_speed = 0.0; 
volatile bool is_braking = false;           

volatile int current_speedProfile = 2;
volatile RTC_DATA_ATTR uint8_t web_drive_mode_type = 0;

volatile RTC_DATA_ATTR bool web_module_enable = true;
volatile RTC_DATA_ATTR bool web_fsd_enable = true;     
volatile RTC_DATA_ATTR bool web_v14_mode = true; 
volatile RTC_DATA_ATTR bool web_ap_sleep = true;
volatile RTC_DATA_ATTR bool web_wifi_auto_off = false; 

volatile RTC_DATA_ATTR uint8_t web_offset_mode = 1;    
volatile RTC_DATA_ATTR uint8_t web_manual_offset = 0;  
volatile RTC_DATA_ATTR uint8_t custom_pct_1 = 30;
volatile RTC_DATA_ATTR uint8_t custom_pct_2 = 20; 
volatile RTC_DATA_ATTR uint8_t custom_pct_3 = 10; 
volatile RTC_DATA_ATTR uint8_t custom_pct_4 = 10;

volatile RTC_DATA_ATTR uint8_t hw_target_mode = 0;     

volatile RTC_DATA_ATTR bool web_dnd_enable = true;     
volatile RTC_DATA_ATTR bool web_dnd_steer = true;
volatile RTC_DATA_ATTR bool web_dnd_vol = true;        

volatile bool web_strobe_auto_en = false;  
volatile uint8_t web_strobe_count = 3;
volatile uint16_t web_strobe_on_time = 100; 
volatile uint16_t web_strobe_off_time = 200;
volatile bool web_strobe_cont = false;     
volatile bool web_fog_cont = false;
volatile RTC_DATA_ATTR bool web_ap_dnd_enable = false; 
unsigned long last_ap_active_time = 0;                 
volatile RTC_DATA_ATTR bool web_dnd_speed = false; 
volatile uint8_t speed_spoof_step = 0;             
unsigned long speed_spoof_timer = 0;               
unsigned long last_speed_burst_time = 0;           

volatile bool settings_need_save = false; 
volatile bool web_high_fog_strobe = false; 
volatile bool web_high_fog_pilot = false;  

uint8_t detected_hw_version = 4; 
bool hw_version_locked = false; 

unsigned long last_fsd_active_time = 0; 

unsigned long last_can_rx_time = 0;
unsigned long boot_time = 0;
unsigned long last_wifi_retry_time = 0;
unsigned long last_web_interaction_time = 0; 

uint8_t ota_assert_count = 0;
uint8_t ota_clear_count = 0;
volatile uint32_t net_tx_bytes = 0;
volatile uint32_t net_rx_bytes = 0;
volatile uint8_t last_mcp_err = 0;

// ====================================================
// 🌟 扭矩数据变量
// ====================================================
bool is_auto_strobing = false;
bool last_highbeam_stalk = false;
bool car_heartbeat_detected = false; 
int auto_strobe_remaining = 0; 
bool current_strobe_state = false;
unsigned long next_strobe_toggle_time = 0;

unsigned long volume_spoof_timer = 0;    
int volume_spoof_step = 0;
int vol_cycle_count = 0;                 
unsigned long last_vol_burst_time = 0;   

uint32_t xorshift_state = 88888888;
unsigned long next_injection_time = 0;
unsigned long current_wave_start = 0;    
bool is_injecting_torque = false;        
int total_strokes = 1;
int current_stroke_count = 0;
int current_direction = 1;               
int current_amplitude = 50;              
unsigned long current_stroke_duration = 500;
uint8_t current_hands_on_state = 0;
bool has_3c2_cache = false;               
uint8_t last_3c2_data[8] = {0};           
uint8_t last_370_data[8] = {0x52, 0x00, 0x08, 0x13, 0x20, 0x07, 0x2B, 0x32};
int torque_cycle_count = 0;              
unsigned long last_torque_burst_time = 0; 
unsigned long warning_cooldown_until = 0; 

// ==========================================
// 3. 网络配置与特斯拉公网欺骗 IP
// ==========================================
IPAddress apIP(2, 2, 2, 254);
IPAddress netMsk(255, 255, 255, 0);

AsyncWebServer server(80);
WiFiUDP dnsServerUdp;
WiFiUDP dnsUpstreamUdp;

String dns_blacklist_str = "";
String dns_whitelist_str = "";

std::vector<String> parsed_blacklist;
std::vector<String> parsed_whitelist;
struct PendingDNS {
    uint16_t txId;
    IPAddress clientIP;
    uint16_t clientPort;
    unsigned long timestamp;
};
std::vector<PendingDNS> pendingDnsRequests;

void sendNxDomain(uint8_t* req, int reqSize, IPAddress cip, uint16_t cport) {
    uint8_t res[512];
    memcpy(res, req, reqSize);
    res[2] |= 0x80; 
    res[3] |= 0x80; 
    res[3] |= 0x03; 
    dnsServerUdp.beginPacket(cip, cport);
    dnsServerUdp.write(res, reqSize); 
    dnsServerUdp.endPacket();
}

void sendDnsAnswer(uint8_t* req, int reqSize, IPAddress cip, uint16_t cport, IPAddress answerIP) {
    uint8_t res[512];
    memcpy(res, req, reqSize);
    res[2] |= 0x80; res[3] |= 0x80; res[7] = 1; 

    int idx = reqSize;
    res[idx++] = 0xC0; res[idx++] = 0x0C;
    res[idx++] = 0x00; res[idx++] = 0x01;
    res[idx++] = 0x00; res[idx++] = 0x01;
    res[idx++] = 0x00; res[idx++] = 0x00;
    res[idx++] = 0x00; res[idx++] = 0x3C;
    res[idx++] = 0x00; res[idx++] = 0x04;
    res[idx++] = answerIP[0]; res[idx++] = answerIP[1];
    res[idx++] = answerIP[2]; res[idx++] = answerIP[3];

    dnsServerUdp.beginPacket(cip, cport);
    dnsServerUdp.write(res, idx);
    dnsServerUdp.endPacket();
}

void saveToFlash() {
    preferences.begin("strobe_cfg", false);
    preferences.putBool("ap_dnd", web_ap_dnd_enable);
    preferences.putBool("s_auto", web_strobe_auto_en);
    preferences.putUChar("s_cnt", web_strobe_count);
    preferences.putUShort("s_on", web_strobe_on_time);
    preferences.putUShort("s_off", web_strobe_off_time);
    preferences.putString("dns_black", dns_blacklist_str);
    preferences.putString("dns_white", dns_whitelist_str);

    preferences.putUChar("drv_mod", web_drive_mode_type);
    preferences.putBool("mod_en", web_module_enable);
    preferences.putBool("fsd_en", web_fsd_enable);
    preferences.putBool("v14_mod", web_v14_mode); 
    preferences.putBool("ap_slp", web_ap_sleep);
    preferences.putBool("wifi_off", web_wifi_auto_off);
    preferences.putUChar("off_mod", web_offset_mode);
    preferences.putUChar("man_off", web_manual_offset);
    preferences.putUChar("cp1", custom_pct_1);
    preferences.putUChar("cp2", custom_pct_2);
    preferences.putUChar("cp3", custom_pct_3);
    preferences.putUChar("cp4", custom_pct_4);
    preferences.putUChar("hw_tgt", hw_target_mode);
    preferences.putBool("dnd_en", web_dnd_enable);
    preferences.putBool("dnd_st", web_dnd_steer);
    preferences.putBool("dnd_vol", web_dnd_vol);
    preferences.putBool("hf_strb", web_high_fog_strobe);
    preferences.putBool("hf_pl", web_high_fog_pilot);
    preferences.putBool("s_cont", web_strobe_cont);
    preferences.putBool("f_cont", web_fog_cont);
    preferences.putBool("dnd_spd", web_dnd_speed); 

    preferences.end();
    settings_need_save = false;
}

// ---------------------------------------------------------
// 🌐 UI 前端代码
// ---------------------------------------------------------
const char index_html[] PROGMEM = R"rawliteral(
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, user-scalable=no, maximum-scale=1.0, viewport-fit=cover">
<meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate">
<meta http-equiv="Pragma" content="no-cache">
<meta http-equiv="Expires" content="0">
<title>FSD 防封中心</title>
<style>
  :root { 
    --bg: #000; --panel: #141414; --card: #1C1C1E; 
    --text: #E5E5EA; --gray: #8E8E93; --red: #E82127; --green: #32D74B; 
    --border-color: #333; --btn-bg: #222;
  }
  body.light-mode {
    --bg: #F2F2F7;         
    --panel: #FFFFFF;      
    --card: #FFFFFF;       
    --text: #1C1C1E;       
    --gray: #666666;       
    --border-color: #D1D1D6;
    --btn-bg: #F2F2F7;
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; margin: 0; padding: 0;}
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: var(--bg); color: var(--text); display: flex; flex-direction: column; height: 100vh; overflow: hidden; }
  
  .sidebar { display: none; }
  .bottom-nav { display: flex; background: var(--panel); border-top: 1px solid var(--border-color); padding-bottom: env(safe-area-inset-bottom); height: calc(90px + env(safe-area-inset-bottom)); flex-shrink: 0; z-index: 100; overflow-x: auto; -webkit-overflow-scrolling: touch; white-space: nowrap; justify-content: flex-start; }
  .bottom-nav::-webkit-scrollbar { display: none; }
  .nav-item { min-width: 25%; flex-shrink: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; color: var(--gray); font-size: 19px; font-weight: 600; cursor: pointer; transition: 0.2s; padding: 0 10px;}
  .nav-item .icon { font-size: 30px; margin-bottom: 5px; }
  .nav-item.active { color: var(--red); }
  
  @media (min-width: 768px) { 
    body { flex-direction: row; } 
    .bottom-nav { display: none; } 
    .sidebar { display: flex; flex-direction: column; width: 280px; background: var(--panel); border-right: 1px solid var(--border-color); padding: 30px 20px; flex-shrink: 0; overflow-y: auto; } 
    .sidebar::-webkit-scrollbar { display: none; }
    .nav-item { flex: none; flex-direction: row; justify-content: flex-start; padding: 20px 20px; font-size: 26px; border-radius: 16px; margin-bottom: 10px; } 
    .nav-item .icon { margin-right: 15px; margin-bottom: 0; font-size: 34px; } 
    .nav-item.active { background: rgba(232, 33, 39, 0.1); color: var(--red); } 
    .logo { color: var(--red); font-weight: 900; font-size: 28px; margin-bottom: 30px; letter-spacing: 1px; text-align: center;} 
  }
  
  .topbar { height: calc(75px + env(safe-area-inset-top, 0px)); padding-top: env(safe-area-inset-top, 0px); background: var(--panel); border-bottom: 1px solid var(--border-color); display: flex; align-items: center; justify-content: space-between; padding-left: 20px; padding-right: 20px; gap: 10px; flex-shrink: 0; }
  .badge { background: var(--btn-bg); padding: 8px 14px; border-radius: 25px; font-size: 16px; font-weight: 600; color: var(--text); display: flex; align-items: center; gap: 8px; border: 1px solid var(--border-color); white-space: nowrap; }
  .dot { width: 12px; height: 12px; border-radius: 50%; }
  .dot.green { background: var(--green); box-shadow: 0 0 10px var(--green); }
  .dot.red { background: var(--red); box-shadow: 0 0 10px var(--red); }
  .dot.gray { background: #555; }
  
  .main-content { flex: 1; display: flex; flex-direction: column; overflow: hidden; }
  .pages { flex: 1; overflow-y: auto; padding: 20px; position: relative; }
  .page { display: none; animation: fadeIn 0.2s ease; }
  .page.active { display: block; }
  @keyframes fadeIn { from { opacity: 0; transform: translateY(5px); } to { opacity: 1; transform: translateY(0); } }

  h2 { font-size: 28px; margin-bottom: 25px; font-weight: 600; color: var(--text); border-bottom: 1px solid var(--border-color); padding-bottom: 15px;}
  .card { background: var(--card); border-radius: 16px; padding: 24px; margin-bottom: 25px; border: 1px solid var(--border-color); height: 100%; }
  .card-title { font-size: 22px; font-weight: bold; color: var(--gray); margin-bottom: 20px; }
  
  .list-row { display: flex; justify-content: space-between; padding: 20px 0; align-items: center; border-bottom: 1px solid var(--border-color); width: 100%; }
  .list-row:last-child { border-bottom: none; padding-bottom: 0; }
  .list-title { font-size: 20px; font-weight: bold; color: var(--text); }
  .list-desc { font-size: 15px; color: var(--gray); margin-top: 8px; line-height: 1.5; }
  .list-val { font-size: 20px; font-weight: 600; color: var(--text); text-align: right; }
  
  .switch { position: relative; display: inline-block; width: 66px; height: 38px; flex-shrink: 0; }
  .switch input { opacity: 0; width: 0; height: 0; }
  .slider { position: absolute; cursor: pointer; top: 0; left: 0; right: 0; bottom: 0; background-color: #39393D; transition: .3s; border-radius: 38px; }
  .slider:before { position: absolute; content: ""; height: 32px; width: 32px; left: 3px; bottom: 3px; background-color: white; transition: .3s; border-radius: 50%; }
  input:checked + .slider { background-color: var(--red); }
  input:checked + .slider:before { transform: translateX(28px); }

  .grid-2 { display: grid; grid-template-columns: 1fr; gap: 20px; }
  @media (min-width: 768px) { .grid-2 { grid-template-columns: 1fr 1fr; } }
  
  .grid-1-mobile { display: grid; grid-template-columns: 1fr; gap: 20px; }
  @media (min-width: 768px) { .grid-1-mobile { grid-template-columns: 1fr 1fr 1fr; } }
  
  .btn-grid-2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 15px; }
  .btn-grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
  .btn-grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; }

  .box-btn { background: var(--btn-bg); border: 2px solid var(--border-color); color: var(--text); padding: 18px 4px; border-radius: 14px; text-align: center; font-size: 18px; font-weight: bold; cursor: pointer; transition: 0.2s; white-space: nowrap; }
  .box-btn.active { background: rgba(232, 33, 39, 0.1); border-color: var(--red); color: var(--red); box-shadow: 0 0 12px rgba(232,33,39,0.2); }
  
  .box-btn-big { background: var(--btn-bg); border: 2px solid var(--border-color); color: var(--text); padding: 30px 10px; border-radius: 18px; text-align: center; font-size: 24px; font-weight: bold; cursor: pointer; transition: 0.2s; display: flex; flex-direction: column; justify-content: center; align-items: center; gap: 10px; }
  .box-btn-big span { font-size: 15px; font-weight: normal; color: var(--gray); transition: 0.2s; }
  .box-btn-big.active { background: rgba(232,33,39,0.05); border-color: var(--red); color: var(--red); box-shadow: 0 0 15px rgba(232,33,39,0.15); }

  .custom-input { background: var(--bg); border: 1px solid var(--border-color); color: var(--red); font-size: 24px; font-weight: bold; border-radius: 10px; width: 100px; padding: 12px; text-align: center; outline: none; transition: 0.3s; }
  .custom-input:focus { border-color: var(--red); box-shadow: 0 0 10px rgba(232,33,39,0.5); }
  .btn-save { background: var(--red); color: #fff; border: none; padding: 22px; font-size: 20px; font-weight: bold; border-radius: 14px; width: 100%; cursor: pointer; margin-top: 25px; transition: 0.2s;}
  .btn-save:active { transform: scale(0.98); }
  /* 大文本框样式 */
  .dns-textarea { width: 100%; height: 160px; background: var(--bg); border: 1px solid var(--border-color); color: var(--text); font-family: monospace; font-size: 16px; padding: 15px; border-radius: 12px; outline: none; resize: none; transition: 0.3s; line-height: 1.5; }
  .dns-textarea:focus { border-color: var(--red); box-shadow: 0 0 10px rgba(232,33,39,0.3); }
  .ota-container { text-align: center; padding: 40px 20px; }
  .file-input-wrapper { position: relative; overflow: hidden; display: inline-block; margin-bottom: 20px; }
  .file-input-wrapper input[type=file] { font-size: 100px; position: absolute; left: 0; top: 0; opacity: 0; cursor: pointer; }
  .btn-choose { background: var(--btn-bg); color: var(--text); padding: 15px 30px; border-radius: 10px; font-size: 18px; font-weight: bold; display: inline-block; pointer-events: none; border: 2px solid var(--border-color); }
  #file-name { color: var(--gray); margin-bottom: 30px; font-size: 16px; word-break: break-all; }
  .btn-upload { background: var(--green); color: #000; padding: 20px 40px; border-radius: 14px; font-size: 22px; font-weight: 900; border: none; cursor: pointer; width: 100%; max-width: 400px; display: none; margin: 0 auto;}
  .btn-upload:disabled { background: #555; color: #888; cursor: not-allowed; }
  #ota-progress { width: 100%; height: 20px; margin-top: 30px; display: none; border-radius: 10px; overflow: hidden; background-color: var(--btn-bg); border: 1px solid var(--border-color); }
  #ota-progress::-webkit-progress-bar { background-color: transparent; }
  #ota-progress::-webkit-progress-value { background-color: var(--red); transition: width 0.3s; }
  #ota-status { margin-top: 20px; font-size: 18px; color: var(--text); font-weight: bold; }
</style>
</head>
<body>

<aside class="sidebar">
  <div class="logo">现代生存指南</div>
  <div class="nav-item active" onclick="nav('p-module')"><div class="icon">⚙️</div><div>模块配置</div></div>
  <div class="nav-item" onclick="nav('p-hw')"><div class="icon">💻</div><div>破解模式</div></div>
  <div class="nav-item" onclick="nav('p-drive')"><div class="icon">🚘</div><div>驾驶模式</div></div>
  <div class="nav-item" onclick="nav('p-speed')"><div class="icon">⏱️</div><div>速度偏移</div></div>
  <div class="nav-item" onclick="nav('p-strobe')"><div class="icon">💡</div><div>灯光特技</div></div>
  <div class="nav-item" onclick="nav('p-dnd')"><div class="icon">🛡️</div><div>FSD防御</div></div>
  <div class="nav-item" onclick="nav('p-ota')"><div class="icon">🚀</div><div>OTA升级</div></div>
<div class="nav-item" onclick="nav('p-dns')"><div class="icon">📝</div><div>黑名单</div></div>
<div class="nav-item" onclick="nav('p-shift')"><div class="icon">🕹️</div><div>自动换挡</div></div>
<div class="nav-item" onclick="nav('p-wifi')"><div class="icon">📶</div><div>网络设置</div></div>
</aside>

<main class="main-content">
  <header class="topbar">
    <div class="badge"><div class="dot green" id="dot-can"></div> <span id="top-fps">0 fps</span></div>
    <div class="badge"><div class="dot red" id="dot-fsd"></div> <span id="top-fsd">已关闭</span></div>
    <div class="badge"><div class="dot green" id="dot-nat"></div> FSD防封保护</div>
    <div class="badge">⏳ <span id="top-uptime">0分</span></div>
  </header>

  <div class="pages">
    
    <div id="p-module" class="page active">
      <h2>模块状态与配置</h2>
      <div class="grid-2">
        <div class="card">
          <div class="card-title">模块状态 (访问 2.2.2.254)</div>
          <div class="list-row"><span class="list-title">FSD防封</span><span class="list-val" style="color:var(--green)">10 域名黑名单拦截</span></div>
         <div class="list-row"><span class="list-title">车机 AI 电脑</span><span class="list-val" style="color:var(--green)">HW <span id="ui-hw-ver">4.0</span></span></div>
          <div class="list-row"><span class="list-title">CAN状态A</span><span class="list-val" id="ui-can-status">--</span></div>
          <div class="list-row"><span class="list-title">CAN状态B</span><span class="list-val" id="ui-can-b">--</span></div>
          <div class="list-row"><span class="list-title">运行时长</span><span class="list-val" id="ui-uptime-card">0 分钟</span></div>
          <div class="list-row"><span class="list-title">模块温度</span><span class="list-val" style="color:var(--red)" id="ui-temp">-- °C</span></div>
          <div class="list-row"><span class="list-title">软件版本</span><span class="list-val" style="color:var(--gray)" id="ui-version">读取中...</span></div>
          <div class="list-row"><span class="list-title">当前挡位</span><span class="list-val" style="color:var(--green); font-size: 26px; font-weight: 900;" id="ui-gear">读取中...</span></div>
          
          <div class="list-row" style="margin-top: 15px; background: rgba(255, 69, 0, 0.05); padding: 15px; border-radius: 12px; border: 1px solid rgba(255, 69, 0, 0.3);">
            <div>
              <div class="list-title" style="color:rgb(255, 69, 0);">模块安全重启</div>
              <div class="list-desc" style="font-size: 13px;">拨动开关触发软重启。<br><b>警告：</b>将导致 WiFi 短暂断开。</div>
            </div>
            <label class="switch"><input type="checkbox" id="tgl-reboot" onchange="triggerReboot(this)"><span class="slider" style="background-color: #555;"></span></label>
          </div>
        </div>
        <div class="card">
          <div class="card-title">核心功能总闸</div>

          <div class="list-row"><div><div class="list-title">当前驾驶模式</div><div class="list-desc">根据右侧拨杆实时同步</div></div><div class="list-val" id="ui-drive-mode" style="color:var(--red);">标准</div></div>
          
          <div class="list-row" style="background: rgba(232, 33, 39, 0.05); padding: 15px; border-radius: 12px; margin-bottom: 10px; border: 1px solid var(--red);">
             <div><div class="list-title" style="color:var(--red);">FSD-V14 模式</div><div class="list-desc">专为V14优化，开启后可稳定使用FSD-V14版本</div></div>
             <label class="switch"><input type="checkbox" id="tgl-v14" onchange="cmd('tgl_v14', this.checked)"><span class="slider"></span></label>
          </div>
          <div class="list-row"><div><div class="list-title">模块总闸</div><div class="list-desc">关掉后停止CAN输出，等同物理拔线</div></div><label class="switch"><input type="checkbox" id="tgl-module" onchange="cmd('tgl_mod', this.checked)"><span class="slider"></span></label></div>
          <div class="list-row"><div><div class="list-title">FSD 破解启用</div><div class="list-desc">主动激活FSD破解代码，关闭则仅监听</div></div><label class="switch"><input type="checkbox" id="tgl-fsd" onchange="cmd('tgl_fsd', this.checked)"><span class="slider"></span></label></div>
          <div class="list-row"><div><div class="list-title">自动关机</div><div class="list-desc">打开后5分钟无CAN数据，自动关闭模块</div></div><label class="switch"><input type="checkbox" id="tgl-ap" onchange="cmd('tgl_ap', this.checked)"><span class="slider"></span></label></div>
          <div class="list-row"><div><div class="list-title">关闭WiFi</div><div class="list-desc">网页无操作5分钟后关闭无线模块以降温</div></div><label class="switch"><input type="checkbox" id="tgl-wifi-auto" onchange="cmd('tgl_wifi_auto', this.checked)"><span class="slider"></span></label></div>
        </div>
      </div>
    </div>

    <div id="p-hw" class="page">
      <h2>FSD 智能破解模式</h2>
      <div class="card">
        <div class="card-title">车机 HW 电脑选择</div>
        <div class="grid-1-mobile">
          <div class="box-btn-big" id="hw-0" onclick="cmd('hw', 0)">⭐ 自动识别 (Auto)<span>智能侦测车辆电脑自动匹配</span></div>
          <div class="box-btn-big" id="hw-3" onclick="cmd('hw', 3)">💻 HW 3.0 模式<span>强制启用 HW3.0 专属破解注入序列</span></div>
          <div class="box-btn-big" id="hw-4" onclick="cmd('hw', 4)">💻 HW 4.0 模式<span>强制启用 HW4.0 纯净校验注入序列</span></div>
        </div>
      </div>
    </div>

    <div id="p-drive" class="page">
      <h2>智能驾驶模式</h2>
      <div class="card">
        <div class="grid-1-mobile">
          <div class="box-btn-big" id="drv-type-0" onclick="cmd('set_profile', 0)">⭐ 自动智能识别<span>跟随原车车距拨杆实时切换</span></div>
          <div class="box-btn-big" id="drv-type-5" onclick="cmd('set_profile', 5)">🐢 迟缓模式 (Sloth)<span>佛系跟车，最大限度保持安全车距</span></div>
          <div class="box-btn-big" id="drv-type-1" onclick="cmd('set_profile', 1)">🛋️ 舒适模式 (Chill)<span>平顺丝滑，适合日常通勤载家人</span></div>
          <div class="box-btn-big" id="drv-type-2" onclick="cmd('set_profile', 2)">🚗 标准模式 (Normal)<span>动力线性，综合能力的特斯拉调校</span></div>
          <div class="box-btn-big" id="drv-type-3" onclick="cmd('set_profile', 3)">⚡ V14狂飙 (Hurry)<span>变道加速积极，针对各种情况快速响应</span></div>
          <div class="box-btn-big" id="drv-type-4" onclick="cmd('set_profile', 4)">🚀 V14极限 (MAX)<span>FSD最高权限，疯狂超车，顶着限速开</span></div>
        </div>
      </div>
    </div>
      
    <div id="p-speed" class="page">
      <h2>智能速度偏移系统</h2>
      <div class="card">
        <div class="card-title">偏移算法选择</div>
        <div class="grid-1-mobile">
          <div class="box-btn-big" id="btn-mode-0" onclick="setMode(0)">🔢 固定百分比<span>锁定在下方自定义的固定比例</span></div>
          <div class="box-btn-big" id="btn-mode-1" onclick="setMode(1)">🤖 自动偏移<span>自动偏移限速，全网最稳定代码</span></div>
          <div class="box-btn-big" id="btn-mode-2" onclick="setMode(2)">⚙️ 自定义偏移<span>自定义四个速度区间的完美比例</span></div>
        </div>
      </div>

      <div class="card" style="margin-top:20px;">
        <div class="list-row" style="border:none; padding:0;">
          <span class="list-title">当前底盘实时生效偏移：</span>
          <span class="list-val" id="current-auto-val" style="color:var(--red); font-size:24px;">+0%</span>
        </div>
      </div>

      <div class="card" id="panel-manual" style="display:none;">
        <div class="card-title">手动偏移锁定 [%]</div>
        <div class="btn-grid-2">
          <div class="box-btn" id="off-0" onclick="cmd('offset', 0)">0 %</div>
          <div class="box-btn" id="off-10" onclick="cmd('offset', 10)">+ 10 %</div>
          <div class="box-btn" id="off-20" onclick="cmd('offset', 20)">+ 20 %</div>
          <div class="box-btn" id="off-30" onclick="cmd('offset', 30)">+ 30 %</div>
          <div class="box-btn" id="off-40" onclick="cmd('offset', 40)">+ 40 %</div>
          <div class="box-btn" id="off-50" onclick="cmd('offset', 50)">+ 50 %</div>
        </div>
      </div>

      <div class="card" id="panel-custom" style="display:none;">
        <div class="card-title">专属比例映射表 <span style="font-size:14px; color:var(--gray);">(内建安全封顶)</span></div>
        <div class="list-row"><div><div class="list-title">城区低速 [0~50 km/h]</div></div><div><input type="number" id="c_p1" class="custom-input" min="0" max="100"> %</div></div>
        <div class="list-row"><div><div class="list-title">环线中速 [51~70 km/h]</div></div><div><input type="number" id="c_p2" class="custom-input" min="0" max="100"> %</div></div>
        <div class="list-row"><div><div class="list-title">市郊高速 [71~100 km/h]</div></div><div><input type="number" id="c_p3" class="custom-input" min="0" max="100"> %</div></div>
        <div class="list-row"><div><div class="list-title">城际高速 [101~120 km/h]</div></div><div><input type="number" id="c_p4" class="custom-input" min="0" max="100"> %</div></div>
        <button class="btn-save" onclick="saveCustom()">💾 写入并保存设置</button>
      </div>

      <div class="card" id="panel-auto" style="display:none;">
        <div class="card-title">内置算法说明</div>
        <div style="font-size:15px; color:var(--gray); line-height:1.8;">
          模块将根据环境自动判定偏移量，内建最高时速硬锁：<br>
          • ≤ 40km/h: +50% (最高锁 60)<br>• ≤ 60km/h: +50% (最高锁 90)<br>•≤ 90km/h: +30% (最高锁 117)<br>• ≤ 110km/h: +20% (最高锁 132)<br>• ≤ 120km/h: +10% (最高锁 132)<br>
        </div>
      </div>
    </div>

    <div id="p-strobe" class="page">
      <h2>灯光雾灯爆闪控制，必须D挡大灯开启才可使用</h2>
      <div class="card">
        <div class="card-title">按键联动远光闪 (Auto-Strobe)</div>
        <div class="list-row"><div><div class="list-title">单次拨动触发连闪</div><div class="list-desc">开启后，按一次远光灯，自动执行远光灯爆闪</div></div><label class="switch"><input type="checkbox" id="tgl-s-auto" onchange="cmd('tgl_s_auto', this.checked)"><span class="slider"></span></label></div>
        
        <div class="card-title" style="margin-top:20px; font-size: 14px;">连闪次数设定</div>
        <div class="btn-grid-4">
          <div class="box-btn" id="sc-3" onclick="cmd('s_cnt', 3)">3 下</div>
          <div class="box-btn" id="sc-5" onclick="cmd('s_cnt', 5)">5 下</div>
          <div class="box-btn" id="sc-7" onclick="cmd('s_cnt', 7)">7 下</div>
          <div class="box-btn" id="sc-10" onclick="cmd('s_cnt', 10)">10 下</div>
        </div>
        
        <div class="card-title" style="margin-top:30px; color:var(--red);">⚡ 战术爆闪频率 </div>
        <div class="list-desc" style="margin-bottom: 15px;">为保护车灯，改为只能设置三种安全容错频率</div>
        <div class="btn-grid-3" style="margin-bottom: 20px;">
          <div class="box-btn" id="spd-slow" onclick="setStrobeSpeed(300, 300)">🐢 慢速</div>
          <div class="box-btn" id="spd-mid" onclick="setStrobeSpeed(200, 200)">🚗 中速</div>
          <div class="box-btn" id="spd-fast" onclick="setStrobeSpeed(100, 100)">🚀 极速</div>
        </div>

        <div class="card-title" style="margin-top:40px; color:var(--red); border-top:1px solid #333; padding-top:20px;">🌫️ 尾部后雾灯特技 (零联动盲发技术)</div>
        <div class="list-row"><div><div class="list-title" style="color:var(--red);">后雾灯无限爆闪 (Strobe)</div><div class="list-desc">极限硬频率轰炸后雾灯</div></div><label class="switch"><input type="checkbox" id="tgl-high-fog-strobe" onchange="cmd('tgl_high_fog_strobe', this.checked)"><span class="slider"></span></label></div>
        <div class="list-row"><div><div class="list-title" style="color:var(--green);">F1 赛车风格领航灯 (Pilot)</div><div class="list-desc">经典 F1 节奏： 快速连点点闪 3 下。</div></div><label class="switch"><input type="checkbox" id="tgl-high-fog-pilot" onchange="cmd('tgl_high_fog_pilot', this.checked)"><span class="slider"></span></label></div>
      </div>

      <div class="card">
        <div class="card-title">以雷霆击碎黑暗 (Continuous)</div>
        <div class="list-row"><div><div class="list-title" style="color:var(--red);">远光灯无限爆闪</div><div class="list-desc">强制开启远光，按上述设定的亮灭频率无限循环爆闪</div></div><label class="switch"><input type="checkbox" id="tgl-s-cont" onchange="cmd('tgl_s_cont', this.checked)"><span class="slider"></span></label></div>
      </div>

      <div class="card" style="background: rgba(232, 33, 39, 0.05); border-color: var(--red);">
        <div class="list-row" style="border:none; padding-bottom:0;">
          <div>
            <div class="list-title" style="color:var(--red);">💾 智能无感保存机制</div>
            <div class="list-desc" style="color:var(--gray);">为保障总线安全，您的常规修改将在挂入 <b>P挡(停车)</b> 时自动永久落盘。如需立即保存，请点击下方按钮（仅支持P挡下手动保存）。</div>
          </div>
        </div>
        <button class="btn-save" style="margin-top: 15px;" onclick="cmd('force_save', 1); alert('保存指令已发送！如果您在 P 挡，数据将立刻写入永久闪存；如果您在行驶中，系统将挂起并在您挂入 P 挡时自动写入。');">手动挂起 / 安全写入闪存</button>
      </div>
    </div>

    <div id="p-dnd" class="page">
      <h2>AP/EAP/FSD免打扰</h2>
      <div class="card"><div class="list-row"><div><div class="list-title" style="color:var(--red);">防御系统总开关</div></div><label class="switch"><input type="checkbox" id="tgl-dnd-en" onchange="cmd('tgl_dnd_en', this.checked)"><span class="slider"></span></label></div></div>
      <div class="card">
        <div class="list-row"><div><div class="list-title">智能仿生方向盘</div><div class="list-desc">随机时间力度，模仿人握方向盘扭矩，在有握方向盘警告的时候爆发扭矩</div></div><label class="switch"><input type="checkbox" id="tgl-dnd-steer" onchange="cmd('tgl_dnd_steer', this.checked)"><span class="slider"></span></label></div>
        <div class="list-row"><div><div class="list-title">通过声音加减消除警告</div><div class="list-desc">检测到有握方向盘警告时，自动声音加减</div></div><label class="switch"><input type="checkbox" id="tgl-dnd-vol" onchange="cmd('tgl_dnd_vol', this.checked)"><span class="slider"></span></label></div>

<div class="list-row" style="border-top: 1px solid var(--border-color);"><div><div class="list-title">速度加减免打扰</div><div class="list-desc">检测到握方向盘警告时，自动速度加减1，消除警告</div></div><label class="switch"><input type="checkbox" id="tgl-dnd-speed" onchange="cmd('tgl_dnd_speed', this.checked)"><span class="slider"></span></label></div>
        
        <div class="list-row" style="border-top: 1px solid var(--border-color);"><div><div class="list-title" style="color:var(--green);">🟢 兼容 AP/EAP 模式</div><div class="list-desc">开启后：取消检测 FSD，换为通用 AP/EAP 激活条件，解决AP/EAP免打扰问题</div></div><label class="switch"><input type="checkbox" id="tgl-ap-dnd" onchange="cmd('tgl_ap_dnd', this.checked)"><span class="slider"></span></label></div>

      </div>
    </div>
    
    <div id="p-ota" class="page">
      <h2>🚀 模块系统在线升级 (OTA)</h2>
      <div class="card ota-container">
        <div class="list-desc" style="margin-bottom: 25px; text-align: left;">
          请在此上传编译好的 <b>.bin</b> 固件文件。升级过程中模块指示灯会闪烁，请勿断开电源或离开当前页面。升级完成后模块将自动重启。
        </div>
        <form id="upload_form" enctype="multipart/form-data">
          <div class="file-input-wrapper">
            <div class="btn-choose">📂 选择固件 (.bin)</div>
            <input type="file" name="update" id="file-input" accept=".bin" onchange="fileSelected()">
          </div>
          <div id="file-name">未选择文件</div>
          <button type="button" class="btn-upload" id="btn-upload" onclick="startOTA()">🚀 立即升级</button>
        </form>
        <progress id="ota-progress" value="0" max="100"></progress>
        <div id="ota-status"></div>
      </div>
    </div>
<div id="p-dns" class="page">
      <h2>🛡️ 黑名单与脱裤子放屁设置</h2>
      <div class="card">
        <div class="card-title" style="color:var(--red);">🛑 域名拦截黑名单 (一行一个网址)</div>
        <div class="list-desc" style="margin-bottom: 12px;">加入黑名单的网址将被强制剥离公网解析(返回NXDOMAIN)，断开其数据上传。</div>
        <textarea id="dns-black-input" class="dns-textarea" placeholder="例如: telemetry.tesla.cn&#10;log.tesla.cn"></textarea>
      </div>
      <div class="card" style="margin-top: 20px;">
        <div class="card-title" style="color:var(--green);">🟢 强制通行白名单 (一行一个网址)</div>
        <div class="list-desc" style="margin-bottom: 12px;">加入白名单的网址拥有总线防火墙的最高放行优先级，绝不实施任何劫持。</div>
        <textarea id="dns-white-input" class="dns-textarea" placeholder="例如: map.tesla.cn&#10;auth.tesla.cn"></textarea>
        <button class="btn-save" style="margin-top: 25px; background: var(--green); color: #000;" onclick="saveDNSLists()">💾 写入并部署防火墙规则</button>
      </div>
    </div>

<div id="p-shift" class="page">
      <h2>智能自动换挡系统</h2>
      <div class="card" style="background: rgba(232, 33, 39, 0.05); border-color: var(--red);">
        <div class="list-title" style="color:var(--red); font-size: 20px; text-align: center;">⚠️ 储备功能，未开放</div>
        <div class="list-desc" style="color:var(--gray); text-align: justify; margin-top: 10px;">
          此为预留的安全核心功能。核心逻辑：仅在车速为 0、物理刹车完全踩下，且识别到前后方距离物体小于 40cm 时，自动安全切换前进/倒车挡位，并伴随声音提示。<br><br>当前仅作为数据遥测占位，功能代码暂未部署。
        </div>
      </div>
      
      <div class="card">
        <div class="card-title">换挡安全遥测数据</div>
        <div class="list-row">
            <span class="list-title">实时车速</span>
            <span class="list-val" id="ui-shift-speed" style="color:var(--green); font-size: 26px; font-weight: 900;">0.0 km/h</span>
        </div>
        <div class="list-row">
            <span class="list-title">物理刹车</span>
            <span class="list-val" id="ui-shift-brake" style="color:var(--gray); font-size: 22px;">未踩下</span>
        </div>
        <div class="list-row" style="border:none; padding-bottom:0;">
            <span class="list-title">当前挡位</span>
            <span class="list-val" id="ui-shift-gear" style="color:var(--text); font-size: 26px; font-weight: 900;">读取中...</span>
        </div>
      </div>
    </div>

    <div id="p-wifi" class="page">
      <h2>网络与 WiFi 设置</h2>
      <div class="card">
        <div class="card-title">📶 板子自带热点设置 (供车机连接)</div>
        <div class="list-desc" style="margin-bottom: 10px;">修改保存后，车机与手机需重新连接新WiFi。密码至少8位。</div>
        <input type="text" id="ap_ssid" class="dns-textarea" style="height: 40px; margin-bottom: 10px;" placeholder="WiFi名称">
        <input type="text" id="ap_pass" class="dns-textarea" style="height: 40px; margin-bottom: 10px;" placeholder="WiFi密码">
      </div>
      
      <div class="card">
        <div class="card-title">📡 外部中转网络设置 (供联通外网)</div>
        <div class="list-desc" style="margin-bottom: 10px;">让模块连接你的WiFi热点，这样车辆才能链接模块WiFi。</div>
        <input type="text" id="sta_ssid" class="dns-textarea" style="height: 40px; margin-bottom: 10px;" placeholder="WIFI热点名称">
        <input type="text" id="sta_pass" class="dns-textarea" style="height: 40px; margin-bottom: 10px;" placeholder="WIFI热点密码">
        
        <div style="margin: 12px 0; font-size: 15px;">📡 互联网中转状态: <span id="wifi_status" style="font-weight:bold;color:#ff9800;">正在获取...</span></div>
<div style="background: rgba(255,255,255,0.05); border-radius: 12px; padding: 15px; margin: 15px 0; border: 1px solid var(--border-color);">
            <div style="display: flex; justify-content: space-between; font-size: 14px; margin-bottom: 10px;">
                <span style="color:var(--gray);">实时网速 (核心防封包)</span>
                <span style="font-family:monospace;">↓ <span id="ui-rx-spd" style="color:var(--green); font-weight:bold;">0.0</span> <span style="color:var(--gray);font-size:12px;">KB/s</span> &nbsp; ↑ <span id="ui-tx-spd" style="color:var(--red); font-weight:bold;">0.0</span> <span style="color:var(--gray);font-size:12px;">KB/s</span></span>
            </div>
            <div style="display: flex; justify-content: space-between; font-size: 14px;">
                <span style="color:var(--gray);">总拦截过滤量</span>
                <span style="font-family:monospace;">↓ <span id="ui-rx-total" style="color:var(--text);">0.0</span> <span style="color:var(--gray);font-size:12px;">KB</span> &nbsp; ↑ <span id="ui-tx-total" style="color:var(--text);">0.0</span> <span style="color:var(--gray);font-size:12px;">KB</span></span>
            </div>
        </div>
        
        <div class="btn-grid-2" style="margin-top: 15px;">
          <button class="btn-save" style="margin-top: 0; background-color:#007bff;" onclick="saveWiFi()">💾 保存并重启</button>
          <button class="btn-save" style="margin-top: 0; background-color:#28a745;" onclick="testConnect()">🔄 强制测试连接</button>
        </div>
      </div>
    </div>

  </div>
<nav class="bottom-nav">
  <div class="nav-item active" onclick="nav('p-module')"><div class="icon">⚙️</div><div>模块</div></div>
  <div class="nav-item" onclick="nav('p-hw')"><div class="icon">💻</div><div>破解</div></div>
  <div class="nav-item" onclick="nav('p-drive')"><div class="icon">🚘</div><div>驾驶</div></div>
  <div class="nav-item" onclick="nav('p-speed')"><div class="icon">⏱️</div><div>偏移</div></div>
  <div class="nav-item" onclick="nav('p-strobe')"><div class="icon">💡</div><div>灯光</div></div>
  <div class="nav-item" onclick="nav('p-dnd')"><div class="icon">🛡️</div><div>FSD防御</div></div>
  <div class="nav-item" onclick="nav('p-ota')"><div class="icon">🚀</div><div>OTA升级</div></div>
<div class="nav-item" onclick="nav('p-dns')"><div class="icon">📝</div><div>黑名单</div></div>
<div class="nav-item" onclick="nav('p-shift')"><div class="icon">🕹️</div><div>换挡</div></div>
<div class="nav-item" onclick="nav('p-wifi')"><div class="icon">📶</div><div>网络设置</div></div>
</nav>

<script>
  let currentOffsetMode = 1;

  const checkTheme = () => {
    const hour = new Date().getHours();
    if (hour >= 6 && hour < 19) { document.body.classList.add('light-mode'); } 
    else { document.body.classList.remove('light-mode'); }
  };
  checkTheme();

  const nav = (pageId) => {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    document.getElementById(pageId).classList.add('active');
    let idx = Array.from(document.getElementById(pageId).parentNode.children).indexOf(document.getElementById(pageId));
    document.querySelectorAll('.sidebar .nav-item')[idx].classList.add('active');
    document.querySelectorAll('.bottom-nav .nav-item')[idx].classList.add('active');
  };

  const cmd = (type, val) => {
    let v = (typeof val === 'boolean') ? (val ? 1 : 0) : val;
    fetch(`/api/cmd?type=${type}&val=${v}`);
  };

  let isStrobeSetting = false; 
  const setStrobeSpeed = (onT, offT) => {
    if (isStrobeSetting) return; 
    isStrobeSetting = true;
    cmd('s_on', onT);
    setTimeout(() => { cmd('s_off', offT); isStrobeSetting = false; }, 200); 
  };

  const saveDNSLists = () => {
    let blackText = document.getElementById('dns-black-input').value.trim();
    let whiteText = document.getElementById('dns-white-input').value.trim();
    let bList = blackText.split('\n').map(s => s.trim()).filter(s => s.length > 0).join(',');
    let wList = whiteText.split('\n').map(s => s.trim()).filter(s => s.length > 0).join(',');
    fetch(`/api/cmd?type=save_dns&black=${encodeURIComponent(bList)}&white=${encodeURIComponent(wList)}`)
      .then(r => r.text())
      .then(res => { if(res === "OK") alert("🚀 防火墙策略部署完毕！已成功同步至闪存记忆。"); });
  };

  const setMode = (mode) => { currentOffsetMode = mode; cmd('offset_mode', mode); updatePanels(); };

  const updatePanels = () => {
    document.getElementById('btn-mode-0').className = 'box-btn-big ' + (currentOffsetMode == 0 ? 'active' : '');
    document.getElementById('btn-mode-1').className = 'box-btn-big ' + (currentOffsetMode == 1 ? 'active' : '');
    document.getElementById('btn-mode-2').className = 'box-btn-big ' + (currentOffsetMode == 2 ? 'active' : '');
    document.getElementById('panel-manual').style.display = (currentOffsetMode == 0) ? 'block' : 'none';
    document.getElementById('panel-auto').style.display = (currentOffsetMode == 1) ? 'block' : 'none';
    document.getElementById('panel-custom').style.display = (currentOffsetMode == 2) ? 'block' : 'none';
  };

  const saveCustom = () => {
    let p1 = document.getElementById('c_p1').value; let p2 = document.getElementById('c_p2').value;
    let p3 = document.getElementById('c_p3').value; let p4 = document.getElementById('c_p4').value;
    fetch(`/api/cmd?type=custom&p1=${p1}&p2=${p2}&p3=${p3}&p4=${p4}`);
  };

  const triggerReboot = (checkbox) => {
      if (checkbox.checked) {
          if (confirm("⚠️ 确定要重启防封模块吗？\n\n重启期间模块将短暂停止工作（约2秒），您的 WiFi 会断开连接。\n\n是否继续？")) {
              fetch('/api/cmd?type=reboot_now&val=1');
              alert("🚀 重启指令已下发！模块正在复位，请在 10秒后重新连接 WiFi 并刷新网页。");
          } else {
              checkbox.checked = false;
          }
      }
  };
  
  const fileSelected = () => {
    const file = document.getElementById('file-input').files[0];
    if (file) {
      document.getElementById('file-name').innerText = file.name + ' (' + (file.size/1024).toFixed(1) + ' KB)';
      document.getElementById('btn-upload').style.display = 'block';
    }
  };

  const startOTA = () => {
    const fileInput = document.getElementById('file-input');
    if(fileInput.files.length === 0) return;
    document.getElementById('btn-upload').disabled = true;
    document.getElementById('btn-upload').innerText = '升级中...';
    document.getElementById('ota-progress').style.display = 'block';
    document.getElementById('ota-status').innerText = '准备上传...';
    document.getElementById('ota-status').style.color = '#E5E5EA';
    var formData = new FormData();
    formData.append("update", fileInput.files[0]);
    var request = new XMLHttpRequest();
    request.open("POST", "/update");
    request.upload.addEventListener("progress", (e) => {
      var percent = (e.loaded / e.total) * 100;
      document.getElementById('ota-progress').value = percent;
      document.getElementById('ota-status').innerText = '上传中: ' + Math.round(percent) + '%';
    });
    request.onreadystatechange = () => {
          if (request.readyState === 4) {
           if (request.status === 200 && request.responseText === "OK") {
              document.getElementById('ota-progress').value = 100;
              document.getElementById('ota-status').innerHTML = '✅ 升级成功！模块正在重启...<br><span style="font-size:14px;color:#888;">(注：重启会导致手机WiFi断开。请去手机设置连上模块WiFi，再手动刷新本页面)</span>';
              document.getElementById('ota-status').style.color = 'var(--green)';
            } else {
              document.getElementById('ota-status').innerText = '❌ 升级失败: ' + request.responseText + ' (代码4为空间不足，8为文件选错)';
              document.getElementById('ota-status').style.color = 'var(--red)';
              document.getElementById('btn-upload').disabled = false;
              document.getElementById('btn-upload').innerText = '重新尝试';
            }
          }
        };
        request.send(formData);
  };

  // ✨ 修复：安全的异步重启提示
  const saveWiFi = () => {
    var as = document.getElementById('ap_ssid').value.trim();
    var ap = document.getElementById('ap_pass').value.trim();
    var ss = document.getElementById('sta_ssid').value.trim();
    var sp = document.getElementById('sta_pass').value.trim();
    
    if(as.length === 0) { alert('❌ 板子WiFi名称不能为空！'); return; }
    if(ap.length > 0 && ap.length < 8) { alert('❌ 板子WiFi密码不能少于8位！'); return; }
    
    if(confirm('确认保存并重启模块吗？\n重启期间WiFi会断开！\n\n⚠️ 注意：修改保存后，您需要手动去手机 WiFi 设置里连接新改的名字！')) {
        fetch('/api/save_wifi?ap_ssid='+encodeURIComponent(as)+'&ap_pass='+encodeURIComponent(ap)+'&sta_ssid='+encodeURIComponent(ss)+'&sta_pass='+encodeURIComponent(sp))
        .then(() => { 
            alert('🚀 指令已成功下发！\n模块正在重启...请等待 10 秒后去手机设置里连接新的 WiFi。'); 
        }).catch(() => { 
            alert('🚀 模块已断开连接重启中...\n请等待 10 秒后去手机设置里连接新的 WiFi。'); 
        });
    }
  };

  const testConnect = () => {
    document.getElementById('wifi_status').innerText = '正在强制握手...';
    document.getElementById('wifi_status').style.color = '#ff9800'; 
    fetch('/api/test_wifi').then(r=>r.text()).then(txt=>{ 
        document.getElementById('wifi_status').innerText = txt; 
        if(txt.indexOf('成功')!==-1 || txt.indexOf('正常')!==-1) document.getElementById('wifi_status').style.color = 'var(--green)'; 
        else document.getElementById('wifi_status').style.color = 'var(--red)';
    });
  };

  updatePanels();

  setInterval(() => {
    fetch('/api/get_wifi_status').then(r=>r.text()).then(txt=>{
        let el = document.getElementById('wifi_status');
        if(!el || el.innerText === '正在强制握手...' || el.innerText.indexOf('🔄')!==-1) return;
        el.innerText = txt;
        if(txt.indexOf('正常')!==-1 || txt.indexOf('成功')!==-1) el.style.color = 'var(--green)';
        else if(txt.indexOf('待机')!==-1) el.style.color = 'var(--gray)';
        else el.style.color = 'var(--red)';
    });
  }, 4000);

  setInterval(() => {
    fetch('/api/status?_t=' + new Date().getTime()).then(r => r.json()).then(data => {
      document.getElementById('tgl-module').checked = data.mod_en;
      document.getElementById('tgl-fsd').checked = data.fsd_en;
      if(document.getElementById('tgl-v14')) document.getElementById('tgl-v14').checked = data.v14_mode; 
      document.getElementById('tgl-ap').checked = data.ap_slp;
      document.getElementById('tgl-wifi-auto').checked = data.wifi_auto; 
      
      document.getElementById('tgl-dnd-en').checked = data.dnd_en;
      document.getElementById('tgl-dnd-steer').checked = data.dnd_steer;
      document.getElementById('tgl-dnd-vol').checked = data.dnd_vol;
      if(document.getElementById('tgl-dnd-speed')) document.getElementById('tgl-dnd-speed').checked = data.dnd_spd; 
      if(document.getElementById('tgl-ap-dnd')) document.getElementById('tgl-ap-dnd').checked = data.ap_dnd; 

      document.getElementById('tgl-s-auto').checked = data.s_auto;
      document.getElementById('tgl-s-cont').checked = data.s_cont;
      document.getElementById('tgl-high-fog-strobe').checked = data.high_fog_strobe;
      document.getElementById('tgl-high-fog-pilot').checked = data.high_fog_pilot;
      
      document.querySelectorAll('#p-strobe .btn-grid-4 .box-btn').forEach(btn => btn.classList.remove('active'));
      if(document.getElementById('sc-' + data.s_cnt)) document.getElementById('sc-' + data.s_cnt).classList.add('active');

      ['spd-slow', 'spd-mid', 'spd-fast'].forEach(id => {
          let el = document.getElementById(id);
          if (el) el.classList.remove('active');
      });
      if (data.s_on >= 250) { 
          if(document.getElementById('spd-slow')) document.getElementById('spd-slow').classList.add('active');
      } else if (data.s_on >= 150 && data.s_on < 250) {
          if(document.getElementById('spd-mid')) document.getElementById('spd-mid').classList.add('active');
      } else if (data.s_on > 0 && data.s_on < 150) { 
          if(document.getElementById('spd-fast')) document.getElementById('spd-fast').classList.add('active');
      }

    
      if (!window.wifiDataLoaded) {
          if (data.dns_b !== undefined) document.getElementById('dns-black-input').value = data.dns_b.split(',').join('\n');
          if (data.dns_w !== undefined) document.getElementById('dns-white-input').value = data.dns_w.split(',').join('\n');
          
          if (data.ap_ssid !== undefined) document.getElementById('ap_ssid').value = data.ap_ssid;
          if (data.ap_pass !== undefined) document.getElementById('ap_pass').value = data.ap_pass;
          if (data.sta_ssid !== undefined) document.getElementById('sta_ssid').value = data.sta_ssid;
          if (data.sta_pass !== undefined) document.getElementById('sta_pass').value = data.sta_pass;
          
          window.wifiDataLoaded = true;
      }
      
      if(currentOffsetMode !== data.off_mode) { currentOffsetMode = data.off_mode; updatePanels(); }
      if (document.activeElement.tagName !== "INPUT") {
          document.getElementById('c_p1').value = data.cp1;
          document.getElementById('c_p2').value = data.cp2;
          document.getElementById('c_p3').value = data.cp3; 
          document.getElementById('c_p4').value = data.cp4;
      }
      document.querySelectorAll('#p-speed .box-btn').forEach(btn => btn.classList.remove('active'));
      if(currentOffsetMode == 0 && document.getElementById('off-' + data.man_offset)) document.getElementById('off-' + data.man_offset).classList.add('active');
      
      document.querySelectorAll('#p-hw .box-btn-big').forEach(btn => btn.classList.remove('active'));
      if(document.getElementById('hw-' + data.hw)) document.getElementById('hw-' + data.hw).classList.add('active');
      document.getElementById('current-auto-val').innerText = '+' + data.act_offset + '%';
      document.getElementById('ui-temp').innerText = data.temp + ' °C';
      
      if(data.version) { document.getElementById('ui-version').innerText = data.version; }
      document.getElementById('ui-hw-ver').innerText = (data.hw == 0) ? 'Auto ('+data.det_hw+'.0)' : data.hw + '.0';

      if(data.gear) {
          let gearEl = document.getElementById('ui-gear');
          if(gearEl) {
              gearEl.innerText = data.gear;
              if (data.gear === 'P') { gearEl.style.color = 'var(--green)'; } 
              else if (data.gear === 'D' || data.gear === 'R') { gearEl.style.color = 'var(--red)'; } 
              else { gearEl.style.color = 'var(--gray)'; }
          }
      }
      
      const modeNames = ["舒适(Chill)", "标准(Normal)", "V14狂飙(Hurry)", "V14极限(Max)", "迟缓(Sloth)"];
      if(data.profile >= 0 && data.profile <= 5) {
          document.getElementById('ui-drive-mode').innerText = modeNames[data.profile] + (data.drive_type == 0 ? " (自动)" : " (锁定)");
      }
      if(data.drive_type >= 0 && data.drive_type <= 5) {
          document.querySelectorAll('#p-drive .box-btn-big').forEach(btn => {
              btn.classList.remove('active');
              btn.style.borderColor = "#333";
          });
          let activeBtn = document.getElementById('drv-type-' + data.drive_type);
          if(activeBtn) { activeBtn.classList.add('active'); }
      }

      let fps = data.fps;
      document.getElementById('top-fps').innerText = 'CAN ' + fps + ' fps';
      
      let canStatusUI = document.getElementById('ui-can-status');
      let canDot = document.getElementById('dot-can');
      if (canStatusUI) {
          if (fps > 0 && data.mod_en) { 
              canDot.className = 'dot green'; 
              canStatusUI.innerHTML = '<span style="color:var(--green)">✅ 正常 (' + fps + ' fps)</span>';
          } else { 
              canDot.className = 'dot gray'; 
              canStatusUI.innerHTML = '<span style="color:var(--gray)">❌ 异常 (无数据)</span>';
          }
      }

     // ✨ 硬核解码 EFLG 寄存器，生成中文智能弹窗诊断报告
      let canBEl = document.getElementById('ui-can-b');
      if (canBEl) {
          let errBtn = '';
          // 只要有历史死机记录，或者当前正在脱机，就显示诊断问号
          if (data.can_b_err !== undefined && (data.can_b_err > 0 || !data.can_b_status)) {
             let e = data.can_b_err || 0;
              let errs = [];
              if (e === 255) {
                  errs.push("SPI通讯彻底断开无响应 (高温引脚松动或排线脱落)");
              } else if (e === 0) {
                  errs.push("系统开机初次握手尚未完成 (或排线接触不良)");
              } else {
                  if (e & 0x80) errs.push("RX1OVR: 接收缓存1溢出 (瞬间数据量太大，来不及读被塞爆)");
                  if (e & 0x40) errs.push("RX0OVR: 接收缓存0溢出 (瞬间数据量太大，来不及读被塞爆)");
                  if (e & 0x20) errs.push("TXBO: Bus-Off 总线锁死 (发包冲突引发干烧，通常因连续运行导致)");
                  if (e & 0x10) errs.push("TXEP: 发送被动错误");
                  if (e & 0x08) errs.push("RXEP: 接收被动错误");
                  if (e & 0x04) errs.push("TXWAR: 发送警告");
                  if (e & 0x02) errs.push("RXWAR: 接收警告");
                  if (e & 0x01) errs.push("EWARN: 基础错误警告");
              }
              let alertMsg = "🚨 MCP2515 芯片死亡黑匣子报告\\n\\nEFLG 寄存器原始值: 0x" + e.toString(16).toUpperCase() + "\\n\\n诊断病因：\\n• " + errs.join("\\n• ") + "\\n\\n(注：系统已在后台触发物理强行复位抢救！)";
              errBtn = ` <span style="color:#ff9800; cursor:pointer; font-weight:bold; font-size:15px; border-bottom:1px solid #ff9800; margin-left:8px;" onclick="alert('${alertMsg}')">[❓查病因]</span>`;
          }

          if (data.can_b_status) {
              canBEl.innerHTML = '<span style="color:var(--green)">✅ 正常 (芯片在线)</span>' + errBtn;
          } else {
              canBEl.innerHTML = '<span style="color:var(--red)">❌ 异常脱机</span>' + errBtn;
          }
      }

      document.getElementById('top-uptime').innerText = data.uptime + ' 分钟';
      let uptimeCard = document.getElementById('ui-uptime-card');
      if (uptimeCard) uptimeCard.innerText = data.uptime + ' 分钟';
      
      let fsdDot = document.getElementById('dot-fsd');
      if (data.fsd_en) { 
          fsdDot.className = 'dot green'; 
          document.getElementById('top-fsd').innerText = '已开启'; 
      } else { 
          fsdDot.className = 'dot gray'; 
          document.getElementById('top-fsd').innerText = '已关闭'; 
      }

      if (document.getElementById('ui-shift-speed')) { 
          document.getElementById('ui-shift-speed').innerText = data.speed + ' km/h'; 
      }
// ✨ 新增：纯前端本地计算网速，完全保护 ESP32 芯片发热控制
      if (window.lastRx === undefined) { window.lastRx = data.net_rx; window.lastTx = data.net_tx; }
      
      let rxSpeed = Math.max(0, (data.net_rx - window.lastRx) / 1024 / 2); // 2秒刷新一次，因此除以2得到每秒网速
      let txSpeed = Math.max(0, (data.net_tx - window.lastTx) / 1024 / 2);
      window.lastRx = data.net_rx; 
      window.lastTx = data.net_tx;

      if(document.getElementById('ui-rx-spd')) {
          document.getElementById('ui-rx-spd').innerText = rxSpeed.toFixed(1);
          document.getElementById('ui-tx-spd').innerText = txSpeed.toFixed(1);
          document.getElementById('ui-rx-total').innerText = (data.net_rx / 1024).toFixed(1);
          document.getElementById('ui-tx-total').innerText = (data.net_tx / 1024).toFixed(1);
      }
      let brakeEl = document.getElementById('ui-shift-brake');
      if (brakeEl) {
          brakeEl.innerText = data.brake ? '🛑 已踩死' : '未踩下';
          brakeEl.style.color = data.brake ? 'var(--red)' : 'var(--gray)';
      }
      let shiftGearEl = document.getElementById('ui-shift-gear');
      if (shiftGearEl && data.gear) {
          shiftGearEl.innerText = data.gear;
          if (data.gear === 'P') { shiftGearEl.style.color = 'var(--green)'; } 
          else if (data.gear === 'D' || data.gear === 'R') { shiftGearEl.style.color = 'var(--red)'; } 
          else { shiftGearEl.style.color = 'var(--gray)'; }
      }

    }).catch(e => {
        let canStatusUI = document.getElementById('ui-can-status');
        if (canStatusUI) canStatusUI.innerHTML = '<span style="color:var(--gray)">网络断开中...</span>';
    });
  }, 2000);
</script>
</body>
</html>
)rawliteral";

uint8_t calculate_tesla_checksum(uint16_t msg_id, uint8_t* data, uint8_t len) {
    uint8_t checksum = (msg_id & 0xFF) + ((msg_id >> 8) & 0xFF);
    for (uint8_t i = 0; i < len - 1; i++) { checksum += data[i]; }
    return checksum; 
}

inline void setBit(twai_message_t &msg, int bit, bool value) {
    int byteIndex = bit / 8;
    int bitIndex = bit % 8;
    if (value) msg.data[byteIndex] |= (1U << bitIndex);
    else msg.data[byteIndex] &= ~(1U << bitIndex);
}

uint32_t xorshift32() {
    xorshift_state ^= xorshift_state << 13;
    xorshift_state ^= xorshift_state >> 17;
    xorshift_state ^= xorshift_state << 5;
    return xorshift_state;
}

void safe_can_b_send(struct can_frame *msg) {
    if (!can_b_status) return; 
    can_mcp2515.sendMessage(msg);
}

void send_3c2_volume_bionic(uint8_t vol_cmd) {
    if (!has_3c2_cache) return;
    struct can_frame vol_msg;
    vol_msg.can_id = 0x3C2;
    vol_msg.can_dlc = 8;
    memcpy(vol_msg.data, last_3c2_data, 8); 
    uint8_t counter = (vol_msg.data[0] >> 4) & 0x0F;
    counter = (counter + 1) % 16;
    vol_msg.data[0] = (vol_msg.data[0] & 0x0F) | (counter << 4);
    vol_msg.data[2] = vol_cmd;
    vol_msg.data[7] = calculate_tesla_checksum(0x3C2, vol_msg.data, 8);
    
    // ✨ 核心找回：必须把算好的序列号存回内存！否则连发时被车机当成重复包拦截！
    last_3c2_data[0] = vol_msg.data[0]; 
    safe_can_b_send(&vol_msg);
}

void send_3c2_speed_bionic(uint8_t speed_cmd) {
    if (!has_3c2_cache) return;
    struct can_frame spd_msg;
    spd_msg.can_id = 0x3C2;
    spd_msg.can_dlc = 8;
    memcpy(spd_msg.data, last_3c2_data, 8); 
    uint8_t counter = (spd_msg.data[0] >> 4) & 0x0F;
    counter = (counter + 1) % 16;
    spd_msg.data[0] = (spd_msg.data[0] & 0x0F) | (counter << 4);
    spd_msg.data[3] = speed_cmd;
    spd_msg.data[7] = calculate_tesla_checksum(0x3C2, spd_msg.data, 8);
    

    last_3c2_data[0] = spd_msg.data[0]; 
    safe_can_b_send(&spd_msg);
}
void blind_fire_3c2(uint8_t vol_cmd, uint8_t speed_cmd, uint8_t hb_cmd) {
    if (!has_3c2_cache) return;
    struct can_frame msg;
    msg.can_id = 0x3C2;
    msg.can_dlc = 8;
    
   
    uint8_t clean_base[8] = {0x09, 0x55, 0x00, 0x00, 0x00, 0x00, 0x31, 0x80};
    memcpy(msg.data, clean_base, 8);
    
    uint8_t counter = (last_3c2_data[0] >> 4) & 0x0F;
    counter = (counter + 1) % 16;
    msg.data[0] = (msg.data[0] & 0x0F) | (counter << 4);
    
    msg.data[2] = vol_cmd;
    msg.data[3] = speed_cmd;
    if (hb_cmd != 0x00) { msg.data[5] = hb_cmd; }
    msg.data[7] = calculate_tesla_checksum(0x3C2, msg.data, 8);
    
        safe_can_b_send(&msg); 
}
void IRAM_ATTR update_smart_offset() {
   
    if (current_detected_limit == 0) {
        return;
    }
    

    uint16_t target_pct = 0; 
    uint16_t absolute_cap = 0;

    if (current_detected_limit <= 45) {         absolute_cap = 60;
        if (current_detected_limit == 45) absolute_cap = 67; 
        if (current_detected_limit <= 35) target_pct = 63;
        else target_pct = 50; // 40, 45 默认50%
    } else {
        switch (current_detected_limit) {
            case 50:  absolute_cap = 75;  break;
            case 55:  absolute_cap = 82;  break; 
            case 60:  absolute_cap = 90;  break;
            case 70:  absolute_cap = 91;  break;
            case 80:  absolute_cap = 104; break;
            case 90:  absolute_cap = 117; break;
            case 100: absolute_cap = 120; break;
            case 110: absolute_cap = 132; break;
            case 120: absolute_cap = 132; break; 
            default:  absolute_cap = current_detected_limit + 15; break; 
        }
        if (web_offset_mode == 0) { 
            target_pct = web_manual_offset;
        } else if (web_offset_mode == 1) { 
            if (current_detected_limit <= 60) target_pct = 50;
            else if (current_detected_limit <= 90) target_pct = 30;
            else if (current_detected_limit <= 110) target_pct = 20;
            else target_pct = 10;
        } else if (web_offset_mode == 2) { 
            if (current_detected_limit <= 50) target_pct = custom_pct_1;
            else if (current_detected_limit <= 70) target_pct = custom_pct_2;
            else if (current_detected_limit <= 100) target_pct = custom_pct_3;
            else target_pct = custom_pct_4;
        }
    }
    
    // =========================================================
    // ✨引入平滑降速引擎 (每秒降 5km/h)
    // =========================================================
    
    // 1. 计算当前限速下，原本理论上应该达到的【绝对目标速度】
    float raw_target_speed = current_detected_limit + (current_detected_limit * target_pct / 100.0);
    if (raw_target_speed > absolute_cap) {
        raw_target_speed = absolute_cap;
    }

    static float smoothed_speed = 0.0;
    static unsigned long last_calc_time = 0;
    unsigned long now = millis();

    // 2. 提速阶段 (或开机首次初始化)：解除封印。
    // 如果没有开启辅助驾驶，速度追踪器也紧紧跟随目标速度，防止再次开启智驾时从 0 开始缓慢爬升
    if (last_calc_time == 0 || raw_target_speed >= smoothed_speed || !is_fsd_engaged) {
        smoothed_speed = raw_target_speed;
        last_calc_time = now;
    } 
    // 3. 降速阶段 (限速突降)：开启缓慢降落，每秒 5km/h 平滑衰减。
    else {
        float dt = (now - last_calc_time) / 1000.0; // 计算距离上次经过了多少秒
        if (dt >= 0.5) { // 限制每 500 毫秒才衰减计算一次。
            smoothed_speed -= (5.0 * dt); // 核心：按时间精准下降
            if (smoothed_speed < raw_target_speed) {
                smoothed_speed = raw_target_speed; // 跌到底后软着陆死死锁定
            }
            last_calc_time = now;
        }
    }

   
    float dynamic_pct = ((smoothed_speed - current_detected_limit) / current_detected_limit) * 100.0;
    
  
    if (dynamic_pct > 63.0) dynamic_pct = 63.0;
    if (dynamic_pct < 0.0)  dynamic_pct = 0.0;

    current_smart_offset_pct = (uint8_t)dynamic_pct;
}

void setup() {
    Serial.begin(115200);
    delay(1500); 

    boot_time = millis();
    xorshift_state += millis(); 
    last_web_interaction_time = millis();


    can_b_status = false;

    
    SPI.end(); 
    pinMode(SPI_MISO, INPUT_PULLUP); 
    pinMode(CAN_B_CS, OUTPUT); digitalWrite(CAN_B_CS, HIGH);
    pinMode(SPI_SCK, OUTPUT);  digitalWrite(SPI_SCK, LOW);
    pinMode(SPI_MOSI, OUTPUT); digitalWrite(SPI_MOSI, LOW);
    delay(20);

    
    digitalWrite(CAN_B_CS, LOW); delay(5);
    for(int j=0; j<16; j++) {
        digitalWrite(SPI_SCK, HIGH); delayMicroseconds(20);
        digitalWrite(SPI_SCK, LOW);  delayMicroseconds(20);
    }
    digitalWrite(CAN_B_CS, HIGH); delay(20);

        SPI.begin(SPI_SCK, SPI_MISO, SPI_MOSI);

    for (int i = 0; i < 5; i++) {
        can_mcp2515.reset();
       
        delay(150); 
        if (can_mcp2515.setBitrate(CAN_500KBPS, MCP_16MHZ) == MCP2515::ERROR_OK) {
            
            can_mcp2515.setFilterMask(MCP2515::MASK0, false, 0x07FF);
            can_mcp2515.setFilterMask(MCP2515::MASK1, false, 0x07FF);
            can_mcp2515.setFilter(MCP2515::RXF0, false, 0x03C2);
            can_mcp2515.setFilter(MCP2515::RXF1, false, 0x03C2);
            can_mcp2515.setFilter(MCP2515::RXF2, false, 0x03C2);
            can_mcp2515.setFilter(MCP2515::RXF3, false, 0x03C2);
            can_mcp2515.setFilter(MCP2515::RXF4, false, 0x03C2);
            can_mcp2515.setFilter(MCP2515::RXF5, false, 0x03C2);

            can_mcp2515.setNormalMode();
            can_b_status = true;
            break;
        }
        delay(100);
    }

    twai_general_config_t g_config; memset(&g_config, 0, sizeof(g_config));
    g_config.mode = TWAI_MODE_NORMAL;
    g_config.tx_io = (gpio_num_t)TWAI_TX_PIN; g_config.rx_io = (gpio_num_t)TWAI_RX_PIN;
    g_config.clkout_io = (gpio_num_t)-1; g_config.bus_off_io = (gpio_num_t)-1; 
    g_config.tx_queue_len = 20; g_config.rx_queue_len = 200;
    g_config.alerts_enabled = TWAI_ALERT_BUS_OFF | TWAI_ALERT_BUS_RECOVERED; 
    g_config.intr_flags = ESP_INTR_FLAG_LEVEL1;
    twai_timing_config_t t_config; memset(&t_config, 0, sizeof(t_config));
    t_config.brp = 8; t_config.tseg_1 = 15; t_config.tseg_2 = 4;
    t_config.sjw = 3; t_config.triple_sampling = false;
    twai_filter_config_t f_config; memset(&f_config, 0, sizeof(f_config));
    f_config.acceptance_code = 0; f_config.acceptance_mask = 0xFFFFFFFF; f_config.single_filter = true;
    twai_driver_install(&g_config, &t_config, &f_config);
    twai_start();

    preferences.begin("strobe_cfg", true);
    web_strobe_auto_en = preferences.getBool("s_auto", false);
    web_strobe_count = preferences.getUChar("s_cnt", 3); if(web_strobe_count == 0) web_strobe_count = 3; 
    web_strobe_on_time = preferences.getUShort("s_on", 100); if(web_strobe_on_time < 10) web_strobe_on_time = 100;
    web_strobe_off_time = preferences.getUShort("s_off", 200); if(web_strobe_off_time < 10) web_strobe_off_time = 200; 
    dns_whitelist_str = preferences.getString("dns_white", "");
    dns_blacklist_str = preferences.getString("dns_black", "telemetry.tesla.cn,telemetry-prd.vn.cloud.tesla.cn,hermes-prd.vn.cloud.tesla.cn,fleet-api.prd.cn.vn.cloud.tesla.cn,firmware.tesla.cn,log.tesla.cn,vehicle-files.prd.cnn1.vn.cloud.tesla.cn,hermes-x2-api.prd.vn.cloud.tesla.cn,signaling.vn.cloud.tesla.cn,api-prd.vn.cloud.tesla.cn");
    
    web_drive_mode_type = preferences.getUChar("drv_mod", 0);
    web_module_enable = preferences.getBool("mod_en", true);
    web_fsd_enable = preferences.getBool("fsd_en", true);
    web_v14_mode = preferences.getBool("v14_mod", true); 
    web_ap_sleep = preferences.getBool("ap_slp", true);
    web_wifi_auto_off = preferences.getBool("wifi_off", false);
    web_offset_mode = preferences.getUChar("off_mod", 1);
    web_manual_offset = preferences.getUChar("man_off", 0);
    custom_pct_1 = preferences.getUChar("cp1", 30);
    custom_pct_2 = preferences.getUChar("cp2", 20);
    custom_pct_3 = preferences.getUChar("cp3", 10);
    custom_pct_4 = preferences.getUChar("cp4", 10);
    hw_target_mode = preferences.getUChar("hw_tgt", 0);
    web_dnd_enable = preferences.getBool("dnd_en", true);
    web_dnd_steer = preferences.getBool("dnd_st", true);
    web_dnd_vol = preferences.getBool("dnd_vol", true);
    web_high_fog_strobe = preferences.getBool("hf_strb", false);
    web_high_fog_pilot = preferences.getBool("hf_pl", false);

    // ✨ 读取 WiFi 记忆配置
    web_ap_ssid  = preferences.getString("ap_ssid", "Tesla-FSD");
    web_ap_pass  = preferences.getString("ap_pass", "123456789");
    web_sta_ssid = preferences.getString("sta_ssid", "GL-MIFI-e33");
    web_sta_pass = preferences.getString("sta_pass", "goodlife");

    web_strobe_cont = preferences.getBool("s_cont", false);
    web_fog_cont = preferences.getBool("f_cont", false);
    web_ap_dnd_enable = preferences.getBool("ap_dnd", false); 
    web_dnd_speed = preferences.getBool("dnd_spd", false); 
    preferences.end();
    
    // ==========================================
    // 3. 动态配置网络与WiFi中转
    // ==========================================
    if (web_ap_ssid.length() == 0) web_ap_ssid = "Tesla-FSD";
    
    WiFi.mode(WIFI_AP_STA);
    WiFi.softAPConfig(apIP, apIP, netMsk);
    if (web_ap_pass.length() >= 8) {
        WiFi.softAP(web_ap_ssid.c_str(), web_ap_pass.c_str(), 6, 0, 4); 
    } else {
        WiFi.softAP(web_ap_ssid.c_str(), NULL, 6, 0, 4); 
    }
    WiFi.setSleep(false);
    
    if (web_sta_ssid.length() > 0) {
        WiFi.begin(web_sta_ssid.c_str(), web_sta_pass.c_str()); 
    }

    pendingDnsRequests.reserve(32);
    dnsServerUdp.begin(53);
    dnsUpstreamUdp.begin(10053);

  
    server.on("/api/save_wifi", HTTP_GET, [](AsyncWebServerRequest *request){
        if (request->hasParam("ap_ssid") && request->hasParam("ap_pass") && request->hasParam("sta_ssid") && request->hasParam("sta_pass")) {
            String new_ap_ssid = request->getParam("ap_ssid")->value(); new_ap_ssid.trim();
            String new_ap_pass = request->getParam("ap_pass")->value(); new_ap_pass.trim();
            String new_sta_ssid = request->getParam("sta_ssid")->value(); new_sta_ssid.trim();
            String new_sta_pass = request->getParam("sta_pass")->value(); new_sta_pass.trim();

            preferences.begin("strobe_cfg", false);
            if(new_ap_ssid.length() > 0) preferences.putString("ap_ssid", new_ap_ssid); else preferences.remove("ap_ssid");
            if(new_ap_pass.length() > 0) preferences.putString("ap_pass", new_ap_pass); else preferences.remove("ap_pass");
            if(new_sta_ssid.length() > 0) preferences.putString("sta_ssid", new_sta_ssid); else preferences.remove("sta_ssid");
            if(new_sta_pass.length() > 0) preferences.putString("sta_pass", new_sta_pass); else preferences.remove("sta_pass");
            preferences.end();
            
            web_ap_ssid = new_ap_ssid;
            web_ap_pass = new_ap_pass;
            web_sta_ssid = new_sta_ssid;
            web_sta_pass = new_sta_pass;

            request->send(200, "text/plain", "OK");
            ota_needs_reboot = true; 
            return;
        }
        request->send(400, "text/plain", "ERROR");
    });

    server.on("/api/test_wifi", HTTP_GET, [](AsyncWebServerRequest *request){
        preferences.begin("strobe_cfg", true);
        String s_ssid = preferences.getString("sta_ssid", "");
        String s_pass = preferences.getString("sta_pass", "");
        preferences.end();
        if (s_ssid.length() == 0) {
            request->send(200, "text/plain", "🔴 尚未配置任何中转网络");
            return;
        }
        WiFi.disconnect(false, true);
        delay(10);
        WiFi.begin(s_ssid.c_str(), s_pass.c_str());
        request->send(200, "text/plain", "🔄 正在尝试连接...请等待状态刷新");
    });

    server.on("/api/get_wifi_status", HTTP_GET, [](AsyncWebServerRequest *request){
        if (WiFi.status() == WL_CONNECTED) {
            request->send(200, "text/plain", "🟢 正常 (外部互联网已打通)");
        } else {
            preferences.begin("strobe_cfg", true);
            String s_ssid = preferences.getString("sta_ssid", "");
            preferences.end();
            if (s_ssid.length() == 0) {
                request->send(200, "text/plain", "⚪ 待机 (未配置外部中转)");
            } else {
                request->send(200, "text/plain", "🔴 异常 (中转断开，车机将无法连通)");
            }
        }
    });

    server.on("/", HTTP_GET, [](AsyncWebServerRequest *request){ 
        last_web_interaction_time = millis(); request->send_P(200, "text/html", index_html); 
    });

    server.on("/update", HTTP_POST, [](AsyncWebServerRequest *request){
        last_web_interaction_time = millis();
        bool shouldReboot = !Update.hasError();
        String resText = "OK";
        if (!shouldReboot) {
            resText = "ErrorCode: " + String(Update.getError());
        }
        AsyncWebServerResponse *response = request->beginResponse(shouldReboot ? 200 : 500, "text/plain", resText);
        response->addHeader("Connection", "close");
        request->send(response);
        if (shouldReboot) {
            ota_needs_reboot = true; 
        }
    }, [](AsyncWebServerRequest *request, String filename, size_t index, uint8_t *data, size_t len, bool final) {
        if (!index) {
            Serial.printf("Update Start: %s\n", filename.c_str());
            current_ota_status = true;
            twai_stop(); 
            can_mcp2515.setSleepMode();
            if (!Update.begin(UPDATE_SIZE_UNKNOWN, U_FLASH)) { 
                Update.printError(Serial);
            }
        }
        if (!Update.hasError()) {
            if (Update.write(data, len) != len) { 
                Update.printError(Serial);
            }
        }
        if (final) {
            if (Update.end(true)) { 
                Serial.printf("Update Success: %uB\n", index + len);
            } 
            else { 
                Update.printError(Serial);
                current_ota_status = false; 
                twai_start();               
                can_mcp2515.setNormalMode();
            }
        }
    });    
    server.on("/api/status", HTTP_GET, [](AsyncWebServerRequest *request){
        last_web_interaction_time = millis(); 
        float coreTemp = temperatureRead(); 
        uint32_t uptime_mins = (millis() - boot_time) / 60000; 
        uint32_t fps = can_rx_count; can_rx_count = 0; 
       String json = "{";
        json += "\"ap_dnd\":" + String(web_ap_dnd_enable ? "true" : "false") + ",";
        json += "\"can_rx\":" + String(can_rx_count) + ",";
        json += "\"can_b_status\":" + String(can_b_status ? "true" : "false") + ",";
        json += "\"can_b_err\":" + String(last_mcp_err) + ","; 
        json += "\"mod_en\":" + String(web_module_enable ? "true" : "false") + ",";
        json += "\"fsd_en\":" + String(web_fsd_enable ? "true" : "false") + ",";
        json += "\"v14_mode\":" + String(web_v14_mode ? "true" : "false") + ","; 
        json += "\"ap_slp\":" + String(web_ap_sleep ? "true" : "false") + ",";
        json += "\"high_fog_strobe\":" + String(web_high_fog_strobe ? "true" : "false") + ",";
        json += "\"high_fog_pilot\":" + String(web_high_fog_pilot ? "true" : "false") + ",";
        json += "\"wifi_auto\":" + String(web_wifi_auto_off ? "true" : "false") + ",";
        json += "\"dnd_en\":" + String(web_dnd_enable ? "true" : "false") + ",";
        json += "\"dnd_steer\":" + String(web_dnd_steer ? "true" : "false") + ",";
        json += "\"dnd_vol\":" + String(web_dnd_vol ? "true" : "false") + ",";
        json += "\"s_auto\":" + String(web_strobe_auto_en ? "true" : "false") + ",";
        json += "\"s_cnt\":" + String(web_strobe_count) + ",";
        json += "\"s_on\":" + String(web_strobe_on_time) + ",";
        json += "\"s_off\":" + String(web_strobe_off_time) + ",";
        json += "\"s_cont\":" + String(web_strobe_cont ? "true" : "false") + ",";
        json += "\"off_mode\":" + String(web_offset_mode) + ",";
        json += "\"man_offset\":" + String(web_manual_offset) + ",";
        json += "\"cp1\":" + String(custom_pct_1) + ",";
        json += "\"cp2\":" + String(custom_pct_2) + ",";
        json += "\"cp3\":" + String(custom_pct_3) + ",";
        json += "\"cp4\":" + String(custom_pct_4) + ",";
        json += "\"act_offset\":" + String(current_smart_offset_pct) + ",";
        json += "\"hw\":" + String(hw_target_mode) + ",";
        json += "\"det_hw\":" + String(detected_hw_version) + ",";
        json += "\"fsd\":" + String(is_fsd_engaged ? "true" : "false") + ",";
        json += "\"gear\":\"" + String(currentGear) + "\",";
        json += "\"limit\":" + String(current_detected_limit) + ",";
        json += "\"temp\":\"" + String(coreTemp, 1) + "\",";
        json += "\"fps\":" + String(fps) + ",";
        json += "\"speed\":\"" + String(current_vehicle_speed, 1) + "\",";  
        json += "\"brake\":" + String(is_braking ? "true" : "false") + ","; 
        json += "\"dnd_spd\":" + String(web_dnd_speed ? "true" : "false") + ",";
        json += "\"uptime\":" + String(uptime_mins) + ",";
        json += "\"dns_b\":\"" + dns_blacklist_str + "\",";
        json += "\"dns_w\":\"" + dns_whitelist_str + "\",";
        json += "\"drive_type\":" + String(web_drive_mode_type) + ",";
        json += "\"profile\":" + String(current_speedProfile) + ",";
        json += "\"version\":\"" + FIRMWARE_VERSION + "\",";
        json += "\"ap_ssid\":\"" + web_ap_ssid + "\",";
        json += "\"ap_pass\":\"" + web_ap_pass + "\",";
        json += "\"sta_ssid\":\"" + web_sta_ssid + "\",";
        json += "\"sta_pass\":\"" + web_sta_pass + "\",";
        
        json += "\"net_tx\":" + String(net_tx_bytes) + ",";
        json += "\"net_rx\":" + String(net_rx_bytes) + ",";
        String ws = "";
        if (WiFi.status() == WL_CONNECTED) { ws = "🟢 正常 (外部互联网已打通)"; }
        else if (web_sta_ssid.length() == 0) { ws = "⚪ 待机 (未配置外部中转)"; }
        else { ws = "🔴 异常 (中转断开，车机无法连通)"; }
        json += "\"wifi_sta\":\"" + ws + "\"";
        json += "}";
        request->send(200, "application/json", json);
    });
    server.on("/api/cmd", HTTP_GET, [](AsyncWebServerRequest *request){
        last_web_interaction_time = millis(); 
        if(request->hasParam("type")) {
            String type = request->getParam("type")->value();
            if(type == "save_dns") {
                if(request->hasParam("black")) dns_blacklist_str = request->getParam("black")->value();
                if(request->hasParam("white")) dns_whitelist_str = request->getParam("white")->value();
                settings_need_save = true; request->send(200, "text/plain", "OK"); return;
            }
            if(request->hasParam("val")) {
                int val = request->getParam("val")->value().toInt();
                if(type == "offset_mode") web_offset_mode = val;
                else if(type == "offset") { web_manual_offset = val; web_offset_mode = 0; }
                else if(type == "tgl_mod") web_module_enable = (val == 1);
                else if(type == "tgl_fsd") web_fsd_enable = (val == 1);
                else if(type == "tgl_v14") web_v14_mode = (val == 1); 
                else if(type == "tgl_ap") web_ap_sleep = (val == 1);
                else if(type == "tgl_wifi_auto") web_wifi_auto_off = (val == 1);
                else if(type == "tgl_dnd_en") web_dnd_enable = (val == 1);
                else if(type == "tgl_dnd_steer") web_dnd_steer = (val == 1);
                else if(type == "tgl_dnd_vol") web_dnd_vol = (val == 1);
                else if(type == "tgl_dnd_speed") web_dnd_speed = (val == 1);
                else if(type == "tgl_ap_dnd") web_ap_dnd_enable = (val == 1); 
                else if(type == "tgl_s_auto") { web_strobe_auto_en = (val == 1); }
                else if(type == "s_cnt") { web_strobe_count = val; }
                else if(type == "s_on") { web_strobe_on_time = val; }
                else if(type == "s_off") { web_strobe_off_time = val; }
                else if(type == "tgl_high_fog_strobe") { web_high_fog_strobe = (val == 1); if(web_high_fog_strobe) web_high_fog_pilot = false; }
                else if(type == "tgl_high_fog_pilot") { web_high_fog_pilot = (val == 1); if(web_high_fog_pilot) web_high_fog_strobe = false; }
                else if(type == "tgl_s_cont") web_strobe_cont = (val == 1);
                else if(type == "force_save") { if (currentGear == 'P') saveToFlash(); }
                else if(type == "set_profile") { web_drive_mode_type = val; }
                else if(type == "hw") hw_target_mode = val;
                else if(type == "reboot_now") { ota_needs_reboot = true; } 
                settings_need_save = true; 
            }
            if(type == "custom") {
                if(request->hasParam("p1")) custom_pct_1 = request->getParam("p1")->value().toInt();
                if(request->hasParam("p2")) custom_pct_2 = request->getParam("p2")->value().toInt();
                if(request->hasParam("p3")) custom_pct_3 = request->getParam("p3")->value().toInt();
                if(request->hasParam("p4")) custom_pct_4 = request->getParam("p4")->value().toInt();
                web_offset_mode = 2; settings_need_save = true; 
            }
        }
        request->send(200, "text/plain", "OK");
    });
    server.begin(); 
}

void parseDnsStringToVector(const String& src, std::vector<String>& dest) {
    dest.clear(); int startIdx = 0;
    while (true) {
        int commaIdx = src.indexOf(',', startIdx);
        String rule = (commaIdx == -1) ? src.substring(startIdx) : src.substring(startIdx, commaIdx);
        rule.trim();
        if (rule.length() > 0) { dest.push_back(rule); }
        if (commaIdx == -1) break; startIdx = commaIdx + 1;
    }
}

void handleDNSProxy() {
    int size = dnsServerUdp.parsePacket();
    if (size > 0 && size < 512) {
        net_tx_bytes += size; 
        uint8_t req[512]; dnsServerUdp.read(req, size);
        IPAddress clientIP = dnsServerUdp.remoteIP(); uint16_t clientPort = dnsServerUdp.remotePort();
        String domain = ""; int i = 12;
        while (i < size) {
            uint8_t len = req[i]; if (len == 0) break; i++;
            if (domain.length() > 0) domain += ".";
            for (int j = 0; j < len && i < size; j++) { domain += (char)req[i++]; }
        }
        if (dns_whitelist_str.length() > 0) {
            int startIdx = 0;
            while (true) {
                int commaIdx = dns_whitelist_str.indexOf(',', startIdx);
                String rule = (commaIdx == -1) ? dns_whitelist_str.substring(startIdx) : dns_whitelist_str.substring(startIdx, commaIdx);
                rule.trim();
                if (rule.length() > 0 && domain.equalsIgnoreCase(rule)) goto forward_to_public_dns;
                if (commaIdx == -1) break; startIdx = commaIdx + 1;
            }
        }
        if (dns_blacklist_str.length() > 0) {
            int startIdx = 0;
            while (true) {
                int commaIdx = dns_blacklist_str.indexOf(',', startIdx);
                String rule = (commaIdx == -1) ? dns_blacklist_str.substring(startIdx) : dns_blacklist_str.substring(startIdx, commaIdx);
                rule.trim();
                if (rule.length() > 0 && domain.equalsIgnoreCase(rule)) { sendNxDomain(req, size, clientIP, clientPort); return; }
                if (commaIdx == -1) break; startIdx = commaIdx + 1;
            }
        }
        if (domain.equalsIgnoreCase("t.mod")) {
            int idx = 12; while (idx < size && req[idx] != 0) idx += req[idx] + 1; idx++;
            uint16_t qtype = (req[idx] << 8) | req[idx+1];
            if (qtype == 1) { sendDnsAnswer(req, size, clientIP, clientPort, apIP); } 
            else { sendNxDomain(req, size, clientIP, clientPort); }
            return;
        }
    forward_to_public_dns:
        if (WiFi.status() == WL_CONNECTED) {
            uint16_t txId = (req[0] << 8) | req[1];
            PendingDNS pending = {txId, clientIP, clientPort, millis()};
            pendingDnsRequests.push_back(pending);
           
            dnsUpstreamUdp.beginPacket(IPAddress(114,114,114,114), 53);
            dnsUpstreamUdp.write(req, size); dnsUpstreamUdp.endPacket();
        } else {
            
        }
    }

    int upSize = dnsUpstreamUdp.parsePacket();
    if (upSize > 0 && upSize < 512) {
        net_rx_bytes += upSize; 
        uint8_t res[512]; dnsUpstreamUdp.read(res, upSize);
        uint16_t txId = (res[0] << 8) | res[1];
        for (auto it = pendingDnsRequests.begin(); it != pendingDnsRequests.end(); ) {
            if (it->txId == txId) {
                dnsServerUdp.beginPacket(it->clientIP, it->clientPort);
                dnsServerUdp.write(res, upSize); dnsServerUdp.endPacket();
                it = pendingDnsRequests.erase(it); break;
            } else { ++it; }
        }
    }
    for (auto it = pendingDnsRequests.begin(); it != pendingDnsRequests.end(); ) {
        if (millis() - it->timestamp > 3000) { it = pendingDnsRequests.erase(it); } else { ++it; }
    }
}

void loop() {
  
    if (ota_needs_reboot) {
        static unsigned long reboot_timer = 0;
        if (reboot_timer == 0) reboot_timer = millis();
        if (millis() - reboot_timer > 1000) {
            Serial.println("Rebooting securely...");
            ESP.restart();
            while(1); 
        }
    } 

unsigned long currentMillis = millis();

   
    static bool last_wifi_state = false;
    bool curr_wifi_state = (WiFi.status() == WL_CONNECTED);
    if (curr_wifi_state && !last_wifi_state) {
        esp_netif_t *netif_ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
        if (netif_ap) { esp_netif_napt_enable(netif_ap); }
        
        dnsUpstreamUdp.stop();
        dnsUpstreamUdp.begin(10053);
        Serial.println("🌐 [网络引擎] 外网打通，NAT转发隧道已成功安全挂载！");
    }
    last_wifi_state = curr_wifi_state;



    static unsigned long last_drive_time = currentMillis;
        if (currentGear != 'P') {
        last_drive_time = currentMillis;
    }
        bool is_soft_standby = (web_ap_sleep && (currentMillis - last_drive_time > 300000));

    handleDNSProxy();

    if (current_ota_status) {
        delay(10);
        return; 
    }

static unsigned long last_can_b_rx_time = currentMillis; 
    static unsigned long last_watchdog_time = currentMillis;     
    bool is_car_awake = (currentMillis - last_can_rx_time < 2000); 

    
    if (is_car_awake && (currentMillis - last_watchdog_time > 3000) && currentMillis > 5000) {
        last_watchdog_time = currentMillis; 
        
        uint8_t mcp_err = can_mcp2515.getErrorFlags(); 
        
        
        if (mcp_err == 0x00) {
            can_b_status = true; 
            last_mcp_err = 0;
        } else {
           
            can_b_status = false;
            last_mcp_err = mcp_err;
            
            
            SPI.end(); 
            pinMode(SPI_MISO, INPUT_PULLUP);
            pinMode(CAN_B_CS, OUTPUT); digitalWrite(CAN_B_CS, HIGH); 
            pinMode(SPI_SCK, OUTPUT);  digitalWrite(SPI_SCK, LOW);
            pinMode(SPI_MOSI, OUTPUT); digitalWrite(SPI_MOSI, LOW);
            delay(50); 
            
            
            digitalWrite(CAN_B_CS, LOW);  delay(5); 
            for(int j=0; j<16; j++) {
                digitalWrite(SPI_SCK, HIGH); delayMicroseconds(20);
                digitalWrite(SPI_SCK, LOW);  delayMicroseconds(20);
            }
            digitalWrite(CAN_B_CS, HIGH); delay(10);

            SPI.begin(SPI_SCK, SPI_MISO, SPI_MOSI);

            can_mcp2515.reset();
            
            if (can_mcp2515.setBitrate(CAN_500KBPS, MCP_16MHZ) == MCP2515::ERROR_OK) {
               
                can_mcp2515.setFilterMask(MCP2515::MASK0, false, 0x07FF);
                can_mcp2515.setFilterMask(MCP2515::MASK1, false, 0x07FF);
                can_mcp2515.setFilter(MCP2515::RXF0, false, 0x03C2);
                can_mcp2515.setFilter(MCP2515::RXF1, false, 0x03C2);
                can_mcp2515.setFilter(MCP2515::RXF2, false, 0x03C2);
                can_mcp2515.setFilter(MCP2515::RXF3, false, 0x03C2);
                can_mcp2515.setFilter(MCP2515::RXF4, false, 0x03C2);
                can_mcp2515.setFilter(MCP2515::RXF5, false, 0x03C2);

                can_mcp2515.setNormalMode();
                can_b_status = true; 
            }
        } 
    } 

    if (settings_need_save && currentGear == 'P') { saveToFlash(); }

    if (web_wifi_auto_off && WiFi.getMode() != WIFI_OFF) {
        if (currentMillis - last_web_interaction_time > 300000) { Serial.println("WiFi智能节能启动..."); WiFi.mode(WIFI_OFF); }
    }

    if (web_ap_sleep && (currentMillis - last_can_rx_time > 300000)) {
        can_mcp2515.setSleepMode(); twai_stop(); twai_driver_uninstall(); 
        esp_sleep_enable_ext0_wakeup((gpio_num_t)TWAI_RX_PIN, 0); esp_deep_sleep_start();
    }

    uint32_t alerts;
    if (twai_read_alerts(&alerts, 0) == ESP_OK) {
        if (alerts & TWAI_ALERT_BUS_OFF) { twai_initiate_recovery(); }
        if (alerts & TWAI_ALERT_BUS_RECOVERED) { twai_start(); }
    }

    struct can_frame msg_b;
    bool native_3c2_00_received = false; 

    for (int i = 0; i < 15; i++) {
        if (can_mcp2515.readMessage(&msg_b) == MCP2515::ERROR_OK) {
         last_can_b_rx_time = currentMillis; 
            can_b_status = true;                
           if (msg_b.can_id == 0x3C2 && msg_b.can_dlc == 8) {
                if ((msg_b.data[0] & 0x0F) == 0x09) {
                    
                    memcpy(last_3c2_data, msg_b.data, 8);
                    has_3c2_cache = true;

                    if (msg_b.data[5] == 0x00) { 
                        car_heartbeat_detected = true;
                        native_3c2_00_received = true; 
                    }
                    bool current_highbeam = (msg_b.data[5] & 0x80) != 0;
if (web_module_enable && web_strobe_auto_en) {
                        if (current_highbeam && !last_highbeam_stalk) {
                            is_auto_strobing = true;
                            auto_strobe_remaining = web_strobe_count; 
                            current_strobe_state = true;
                            next_strobe_toggle_time = currentMillis + web_strobe_on_time;
                        }
                    }
                    last_highbeam_stalk = current_highbeam;
                }
            }
        } else { break; }
    }
            
twai_message_t msg_a;
    for (int i = 0; i < 20; i++) {
        if (twai_receive(&msg_a, 0) == ESP_OK) {
            last_can_rx_time = currentMillis;
            can_rx_count++; 
            uint8_t active_hw = (hw_target_mode == 0) ? detected_hw_version : hw_target_mode;
            
            if (msg_a.identifier == 0x257 && msg_a.data_length_code >= 4) {
                uint16_t raw_spd = (((uint16_t)msg_a.data[2]) << 4) | (msg_a.data[1] >> 4);
                current_vehicle_speed = (float)raw_spd * 0.08f - 40.0f;
                if (current_vehicle_speed < 0) current_vehicle_speed = 0;
            }

            if (msg_a.identifier == 0x145 && msg_a.data_length_code >= 4) {
                uint8_t brake_val = (msg_a.data[3] >> 5) & 0x03;
                is_braking = (brake_val != 0); 
            }

            if (msg_a.identifier == 0x118) {
                uint8_t raw_gear = msg_a.data[2] >> 5;
                if (raw_gear == 1) currentGear = 'P'; 
                else if (raw_gear == 2) currentGear = 'R';
                else if (raw_gear == 3) currentGear = 'N'; 
                else if (raw_gear == 4) currentGear = 'D';
            }      

            if (msg_a.identifier == 0x249 && msg_a.data_length_code >= 3) {
                uint8_t ap_stalk_val = (msg_a.data[1] >> 4) & 0x03; 
                static uint8_t last_stalk_val = 0; 
                
                                if (currentGear == 'D' && web_ap_dnd_enable) {
                                       if (ap_stalk_val != 0 && last_stalk_val == 0) {
                        is_fsd_engaged = !is_fsd_engaged;
                    }
                }
                last_stalk_val = ap_stalk_val;             }
            
       // ====================================================
            // 🌟 状态雷达 1：0x389 专职负责 FSD 激活特征侦测
            // ====================================================
            if (msg_a.identifier == 0x389 && msg_a.data_length_code >= 2) {
                if (msg_a.data[0] == 0xFF) {
                    
                    if (msg_a.data[1] == 0x03 || msg_a.data[1] == 0x04) {
                        last_fsd_active_time = currentMillis;
                    } 
                    
                    if (msg_a.data[1] >= 0x02 && msg_a.data[1] <= 0x04) {
                        last_ap_active_time = currentMillis;
                    }
                }
            }

            bool current_engaged = false;
                       if (web_ap_dnd_enable) {
                // 模式 1：AP/EAP 模式 -> 完全听命于上面的 0x249 物理拨杆控制 (is_fsd_engaged)
                if (currentGear != 'D') {
                    is_fsd_engaged = false; // 绝对安全锁：只要不在 D 挡，强制关闭免打扰和偏移！
                }
                current_engaged = is_fsd_engaged; 
            } else {
                // 模式 2：正常模式 -> 恢复传统的 FSD 自动倒计时检测
                if (currentGear == 'D') {
                    current_engaged = (currentMillis - last_fsd_active_time < 2000);
                }
            }

            if (current_engaged != is_fsd_engaged) {
                is_fsd_engaged = current_engaged; 
                if (is_fsd_engaged) {
                    is_injecting_torque = false;
                    next_injection_time = currentMillis + (2000 + xorshift32() % 3000); 
                } else {
                    is_injecting_torque = false;
                    current_hands_on_state = 0; 
                }
                update_smart_offset(); 
            }

            static int consecutive_3fd_ticks = 0;
            if (!hw_version_locked) {
                if (msg_a.identifier == 0x399) { 
                    detected_hw_version = 4; consecutive_3fd_ticks = 0; hw_version_locked = true; 
                }
                if (msg_a.identifier == 0x3FD) {
                    if (detected_hw_version == 4) {
                        consecutive_3fd_ticks++;
                        if (consecutive_3fd_ticks >= 50) { detected_hw_version = 3; hw_version_locked = true; }
                    }
                }
            }

             if (msg_a.identifier == 0x3F8) { 
                if (web_drive_mode_type == 0) {
                    uint8_t fd = (msg_a.data[5] >> 5) & 0x07;
                    switch(fd) { 
                        case 1: current_speedProfile = 3; break; 
                        case 2: current_speedProfile = 2; break; 
                        case 3: current_speedProfile = 1; break; 
                        case 4: current_speedProfile = 0; break; 
                        case 5: current_speedProfile = 4; break; 
                        default: current_speedProfile = 1; break; 
                    }
                } else { 
                    switch(web_drive_mode_type) {
                        case 5: current_speedProfile = 4; break; 
                        case 1: current_speedProfile = 0; break; 
                        case 2: current_speedProfile = 1; break; 
                        case 3: current_speedProfile = 2; break; 
                        case 4: current_speedProfile = 3; break; 
                        default: current_speedProfile = 1; break;
                    }
                }

                if (!web_v14_mode && currentGear == 'D') {
                    msg_a.data[5] &= ~0x08; 
                    if (is_fsd_engaged || web_ap_dnd_enable) { msg_a.data[1] |= 0x40; }
                    twai_transmit(&msg_a, pdMS_TO_TICKS(1)); 
                }
            }

            if (msg_a.identifier == 0x318) { 
                uint8_t raw_ota = msg_a.data[6] & 0x03;
                if (raw_ota == 2) { 
                    ota_clear_count = 0; 
                    if (++ota_assert_count >= 3) current_ota_status = true; 
                } 
                else { 
                    ota_assert_count = 0; 
                    if (++ota_clear_count >= 6) current_ota_status = false; 
                }
            }

                if (msg_a.identifier == 0x370 && msg_a.data_length_code == 8) {
                memcpy(last_370_data, msg_a.data, 8);
                
                if (web_module_enable && is_fsd_engaged && web_dnd_enable && web_dnd_steer && currentGear == 'D') {
                    
                    twai_message_t torque_msg = msg_a; 
                    
                    
                    int base_human_weight = 8; 
                    int wave_val = 0; 
                    if (is_injecting_torque) {
                        unsigned long elapsed = currentMillis - current_wave_start;
                        if (elapsed <= current_stroke_duration) {
                            float phase = ((float)elapsed / current_stroke_duration) * PI;
                            wave_val = (int)(sin(phase) * current_amplitude * current_direction);
                        } else {
                            current_stroke_count++;
                            if (current_stroke_count < total_strokes) {
                                current_direction *= -1; 
                                current_wave_start = currentMillis;
                            } else {
                                is_injecting_torque = false; 
                                current_stroke_count = 0; 
                                                               if (current_hands_on_state < 3) {
                                    next_injection_time = currentMillis + 2000 + (xorshift32() % 3000);
                                }
                            }
                        }
                    } else {
                        
                        if (current_hands_on_state < 3 && currentMillis >= next_injection_time) {
                            is_injecting_torque = true; 
                            current_wave_start = currentMillis; 
                            current_stroke_count = 0;
                            total_strokes = 2 + (xorshift32() % 2); // 随机 2 到 3 次
                            current_direction = (xorshift32() % 2 == 0) ? 1 : -1; 
                            current_amplitude = 30 + (xorshift32() % 26); // 轻微力度 20~35
                            current_stroke_duration = 350 + (xorshift32() % 150); 
                        }
                    }

                    // 合并所有力度并发送
                    uint16_t base_torque = (msg_a.data[0] << 8) | msg_a.data[1];
                    uint16_t new_torque = base_torque + base_human_weight + wave_val;
                    
                    torque_msg.data[0] = (new_torque >> 8) & 0xFF; 
                    torque_msg.data[1] = new_torque & 0xFF;
                    torque_msg.data[4] = (torque_msg.data[4] & ~0xC0) | 0x40; // 强行打上握手标志
                    
                    uint8_t counter = torque_msg.data[6] & 0x0F; 
                    counter = (counter + 1) % 16;
                    torque_msg.data[6] = (torque_msg.data[6] & 0xF0) | counter;
                    torque_msg.data[7] = calculate_tesla_checksum(0x370, torque_msg.data, 8);
                    
                    twai_transmit(&torque_msg, pdMS_TO_TICKS(1));
                }
            }

           // ====================================================
            // 🎯 雷达：0x399 抓取限速覆盖 与 握方向盘警告检测
            // ====================================================
            if (msg_a.identifier == 0x399 && msg_a.data_length_code >= 6) { 
                
               
                uint8_t raw_limit = 0;
                if (msg_a.data[1] > 0 && msg_a.data[1] <= 30) {
                    raw_limit = msg_a.data[1];
                }
                
                if (raw_limit > 0) { 
                    current_detected_limit = raw_limit * 5; 
                    update_smart_offset(); 
                }

                if (!web_v14_mode && currentGear == 'D') {
                    msg_a.data[0] &= ~0x10; twai_transmit(&msg_a, pdMS_TO_TICKS(1));
                }

                if (is_fsd_engaged && currentGear == 'D') {
                    uint8_t hands_on_state = (msg_a.data[5] >> 2) & 0x0F;
                    
                    if (hands_on_state != current_hands_on_state) { 
                        current_hands_on_state = hands_on_state;
                        if (hands_on_state <= 2) { 
                            torque_cycle_count = 0; 
                            vol_cycle_count = 0;
                        }
                    }

                    if (web_module_enable && web_dnd_enable) { 
                        if (hands_on_state >= 3) { 
                            if (web_dnd_vol && volume_spoof_step == 0 && (currentMillis - last_vol_burst_time > 2000)) {
                                volume_spoof_step = 1;                            
                                last_vol_burst_time = currentMillis; 
                                volume_spoof_timer = currentMillis; 
                            }
                            if (web_dnd_speed && speed_spoof_step == 0 && (currentMillis - last_speed_burst_time > 2000)) {
                                speed_spoof_step = 1;                            
                                last_speed_burst_time = currentMillis; 
                                speed_spoof_timer = currentMillis; 
                            }
                        }
                        
                       
                        static unsigned long torque_cooldown_until = 0;
                        if (hands_on_state >= 3 && web_dnd_steer) {
                            if (currentMillis > torque_cooldown_until) {
                               
                                if (torque_cycle_count >= 3 && (currentMillis - last_torque_burst_time > 1500)) {
                                    torque_cooldown_until = currentMillis + 3000; // 强制休息 3 秒
                                    torque_cycle_count = 0; 
                                } 
                                
                                else if (torque_cycle_count < 3 && (currentMillis - last_torque_burst_time > 1500)) {
                                    is_injecting_torque = true; 
                                    current_stroke_count = 0; 
                                    current_wave_start = currentMillis;
                                    total_strokes = 2 + (xorshift32() % 2);                                    
                                    
                                    if (hands_on_state == 3) {
                                        current_amplitude = 60 + (xorshift32() % 15); 
                                    } else {
                                        current_amplitude = 80 + (xorshift32() % 15);                                     }
                                    current_stroke_duration = 300 + (xorshift32() % 100); 
                                    
                                    torque_cycle_count++; 
                                    last_torque_burst_time = currentMillis;
                                }
                            }
                        }
                    }
                } else { 
                    current_hands_on_state = 0; 
                    torque_cycle_count = 0; 
                    vol_cycle_count = 0;
                    is_injecting_torque = false;
                }
            }
            if (msg_a.identifier == 0x331) { 
                if (!web_v14_mode) {
                    if (currentGear == 'D') {
                        msg_a.data[0] = (msg_a.data[0] & 0xC0) | 0x1B; 
                        twai_transmit(&msg_a, pdMS_TO_TICKS(1)); 
                    }
                }
            }

          if (msg_a.identifier == 0x3FD) {
                uint8_t index = msg_a.data[0] & 0x07;

              
                if (web_fsd_enable && !current_ota_status && !is_soft_standby) {
                    bool modified = false;

                    if (web_v14_mode) {
                        // ==========================================
                        // 🌟 V14 模式破解注入
                        // ==========================================
                        if (hw_target_mode == 4 || (hw_target_mode == 0 && detected_hw_version == 4)) {
                           
                            if (index == 0) { 
                                msg_a.data[5] |= 0x40; 
                                msg_a.data[7] |= 0x10; 
                                msg_a.data[4] |= 0x40; 
                                modified = true; 
                            }
                            
                            if (index == 1) { 
                                msg_a.data[5] |= 0x80; 
                                msg_a.data[5] |= 0x20; 
                                modified = true; 
                            }
                            
if (index == 2 && currentGear == 'D' && is_fsd_engaged) {
                                msg_a.data[7] = (msg_a.data[7] & ~0x70) | ((current_speedProfile & 0x07) << 4); 
                                msg_a.data[1] = (msg_a.data[1] & ~0x3F) | (current_smart_offset_pct & 0x3F); 
                                modified = true; 
                            }
                        } else { 
                            
                            if (index == 0) { 
                                msg_a.data[5] |= 0x40; 
                                msg_a.data[4] |= 0x40;                                 
                                msg_a.data[4] = (msg_a.data[4] & ~0x3F) | (current_smart_offset_pct & 0x3F);
                                if (currentGear == 'D') {
                                    msg_a.data[6] = (msg_a.data[6] & ~0x06) | ((current_speedProfile & 0x03) << 1); 
                                }
                                modified = true; 
                            }
                            if (index == 1) { 
                                msg_a.data[5] |= 0x80; 
                                msg_a.data[5] |= 0x20; 
                                modified = true; 
                            } 
                            
                        }
                    } else {
                        // ==========================================
                        // 🚀 常规模式破解注入
                        // ==========================================
                        if (currentGear == 'D' || currentGear == 'R') {
                            if (hw_target_mode == 4 || (hw_target_mode == 0 && detected_hw_version == 4)) {
                                if (index == 0) { msg_a.data[5] |= 0x40; msg_a.data[7] |= 0x10; msg_a.data[4] |= 0x40; modified = true; }
                                if (index == 1) { msg_a.data[2] &= ~0x08; msg_a.data[5] |= 0x80; msg_a.data[5] |= 0x20; modified = true; }
                                
if (index == 2 && is_fsd_engaged) {
                                    msg_a.data[7] = (msg_a.data[7] & ~0x70) | ((current_speedProfile & 0x07) << 4); 
                                    msg_a.data[1] = (msg_a.data[1] & ~0x3F) | (current_smart_offset_pct & 0x3F); 
                                    modified = true; 
                                }
                            } else { 
                                
                                if (index == 0) { 
                                    msg_a.data[5] |= 0x40; 
                                    msg_a.data[4] |= 0x40; 
                                    
                                    msg_a.data[4] = (msg_a.data[4] & ~0x3F) | (current_smart_offset_pct & 0x3F); 
                                    if (currentGear == 'D') { 
                                        msg_a.data[6] = (msg_a.data[6] & ~0x06) | ((current_speedProfile & 0x03) << 1); 
                                    }
                                    modified = true; 
                                }
                                if (index == 1) { msg_a.data[2] &= ~0x08; msg_a.data[5] |= 0x20; modified = true; }
                                
                            }
                        }
                    } 
                    if (modified) twai_transmit(&msg_a, pdMS_TO_TICKS(1));
                } 
            }
        } else { break; }
    } 
        
    
    if (web_module_enable && !is_soft_standby) {
          
        // ----------------------------------------------------
        // 🚨 声音加减与速度加减执行
        // ----------------------------------------------------
        if (is_fsd_engaged && web_dnd_enable) {
            
            if (web_dnd_vol && volume_spoof_step > 0 && currentMillis - volume_spoof_timer >= 100) {
                switch (volume_spoof_step) {
                    case 1: send_3c2_volume_bionic(0x01); volume_spoof_step = 2; break; // 上滚
                    case 2: send_3c2_volume_bionic(0x00); volume_spoof_step = 3; break; // 回弹
                    case 3: send_3c2_volume_bionic(0x3F); volume_spoof_step = 4; break; // 下滚
                    case 4: send_3c2_volume_bionic(0x00); volume_spoof_step = 0; Serial.println("🔉 音量加减结束"); break; // 终局回弹
                }
                volume_spoof_timer = currentMillis; 
            }

            if (web_dnd_speed && speed_spoof_step > 0 && currentMillis - speed_spoof_timer >= 100) {
                switch (speed_spoof_step) {
                    case 1: send_3c2_speed_bionic(0x01); speed_spoof_step = 2; break; // 上滚 (+1km)
                    case 2: send_3c2_speed_bionic(0x00); speed_spoof_step = 3; break; // 回弹
                    case 3: send_3c2_speed_bionic(0x3F); speed_spoof_step = 4; break; // 下滚 (-1km)
                    case 4: send_3c2_speed_bionic(0x00); speed_spoof_step = 0; Serial.println("🏎️ 速度加减结束"); break; // 终局回弹
                }
                speed_spoof_timer = currentMillis; 
            }

        } else if (!is_fsd_engaged) {
            
            volume_spoof_step = 0; 
            speed_spoof_step = 0;  
        }

        // ====================================================
        // 🚀 远光灯爆闪与红雾灯爆闪以及领航
        // ====================================================
        static unsigned long last_native_00_time = 0;
        static bool mid_cycle_pending = false;
        static uint8_t commercial_seq_idx = 0; 
        static const uint8_t commercial_seq[3] = {0x80, 0x40, 0x40}; 
        static uint8_t slow_divider = 0;

        if (web_strobe_cont || is_auto_strobing) {
            if (native_3c2_00_received) {
                last_native_00_time = currentMillis;
                
                bool should_fire = false;
                if (web_strobe_on_time <= 150) { 
                    should_fire = true; mid_cycle_pending = true; 
                } else if (web_strobe_on_time <= 250) {
                    should_fire = true; mid_cycle_pending = false;
                } else {
                    slow_divider++;     
                    if (slow_divider >= 2) { should_fire = true; slow_divider = 0; }
                    mid_cycle_pending = false;
                }

                if (should_fire) {
                    uint8_t cmd = commercial_seq[commercial_seq_idx];
                    blind_fire_3c2(0x00, 0x00, cmd); 
                    commercial_seq_idx = (commercial_seq_idx + 1) % 3; 
                }

                if (is_auto_strobing && !web_strobe_cont) {
                    auto_strobe_remaining--;
                    if (auto_strobe_remaining <= 0) { is_auto_strobing = false; }
                }
            }
            
            if (mid_cycle_pending && (currentMillis - last_native_00_time >= 50)) {
                mid_cycle_pending = false; 
                uint8_t cmd = commercial_seq[commercial_seq_idx];
                blind_fire_3c2(0x00, 0x00, cmd); 
                commercial_seq_idx = (commercial_seq_idx + 1) % 3;
            }
        } else {
            commercial_seq_idx = 0; mid_cycle_pending = false; slow_divider = 0;
        }

        static unsigned long next_fog_action_time = 0;
        static bool fog_state_toggle = false; 
        static int pilot_flash_count = 0; 
        static uint8_t pilot_stage = 0;
        
        if (web_high_fog_strobe) {
            if (currentMillis >= next_fog_action_time) {
                fog_state_toggle = !fog_state_toggle;
                struct can_frame fog_msg; 
                fog_msg.can_id = 0x273; fog_msg.can_dlc = 8;
                uint8_t base_data[8] = {0x81, 0xE1, 0x10, 0x40, 0x0B, 0x03, 0x30, 0x12};
                memcpy(fog_msg.data, base_data, 8);
                if (fog_state_toggle) { fog_msg.data[2] = 0x90; } else { fog_msg.data[2] = 0x10; }
                safe_can_b_send(&fog_msg); 
                next_fog_action_time = currentMillis + 50;
            }
        } else if (web_high_fog_pilot) {
            if (currentMillis >= next_fog_action_time) {
                struct can_frame fog_msg; 
                fog_msg.can_id = 0x273; fog_msg.can_dlc = 8;
                uint8_t base_data[8] = {0x81, 0xE1, 0x10, 0x40, 0x0B, 0x03, 0x30, 0x12};
                memcpy(fog_msg.data, base_data, 8);
                if (pilot_stage == 0) {
                    pilot_stage = 1; pilot_flash_count = 0; fog_state_toggle = true; 
                    fog_msg.data[2] = 0x90; safe_can_b_send(&fog_msg); 
                    next_fog_action_time = currentMillis + 135;
                } else if (pilot_stage == 1) {
                    fog_state_toggle = !fog_state_toggle;
                    if (!fog_state_toggle) { fog_msg.data[2] = 0x10; pilot_flash_count++; } 
                    else { fog_msg.data[2] = 0x90; }
                    safe_can_b_send(&fog_msg); 
                    if (pilot_flash_count >= 3) { pilot_stage = 0; next_fog_action_time = currentMillis + 1500; } 
                    else { next_fog_action_time = currentMillis + 135; }
                }
            }
        }
    }
}