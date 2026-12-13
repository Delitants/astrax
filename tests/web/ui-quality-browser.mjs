// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

import assert from 'node:assert/strict';
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {join} from 'node:path';
import test from 'node:test';

const {chromium} = createRequire(import.meta.url)(process.env.ASTRAX_PLAYWRIGHT_MODULE || 'playwright');
const web = new URL('../../web/', import.meta.url);
const origin = 'https://astrax.test';
const output = process.env.ASTRAX_UI_AUDIT_DIR;
const types = {html:'text/html', css:'text/css', js:'text/javascript', png:'image/png', svg:'image/svg+xml'};
const time = '2026-12-12T20:00:00Z';
const runtime = {state:'locked', bitrate_kbps:3200, packets:4500, placement:{actual_card_id:'card-a',actual_address:'0.0'}};
const card = {id:'card-a', address:'0.0', device_key:'fixture-a', model:'Fixture DVB-S2 frontend', present:true,
  status:'active', active_streams:1, active_sessions:1, delivery_systems:['dvbs2'],
  signal:{locked:true,signal_percent:78,snr_percent:70}, config:{alias:'Satellite tuner',enabled:true}};
const feed = 'https://source.example.test/live/' + 'segment'.repeat(18) + '.ts';
const user = {username:'admin', role:'administrator', enabled:true};
const reads = {
  '/api/v1/status':{version:'0.1.2',build:'Go 1.26.9',uptime_seconds:15000,
    total_streams:2,enabled_streams:2,running_streams:2,
    resources:{load_1m:0.45,memory:{used_bytes:2**30,total_bytes:16*2**30}}},
  '/api/v1/streams':{streams:[{id:'external-a',name:'External news',protocol:'mpegts',enabled:true,input_url:feed,
    output_url:'http://stream.example.test:8000/news',runtime:{...runtime,state:'running',uptime_seconds:724}}]},
  '/api/v1/softcams':{softcams:[{id:'cam-a',name:'Fixture softcam',type:'newcamd',host:'cam.example.test',
    port:9000,username:'fixture',enabled:true,runtime:{state:'online',latency_ms:24}}]},
  '/api/v1/dvb-cards':{items:[card],total:1,summary:{total:1,active:1,available:0,busy_external:0,error:0,offline:0,disabled:0},
    refreshed_at:time,facets:{models:[card.model],delivery_systems:['dvbs2']}},
  '/api/v1/dvb-cards/card-a':card,
  '/api/v1/dvb-streams':{items:[{id:'dvb-a',name:'Satellite news',group_id:'news',protocol:'udp',
    output_url:'udp://239.1.1.1:4000',dvb:{delivery_system:'dvbs2',service_id:1,frequency_khz:11000000,adapter:{mode:'auto'}},
    enabled:true,runtime}],total:1,facets:{groups:{news:1},statuses:{running:1},requested_adapters:{},
      actual_adapters:{'card-a':1},delivery_systems:{dvbs2:1},protocols:{udp:1}}},
  '/api/v1/dvb-groups':{groups:[{id:'news',name:'News'}],counts:{'':0,news:1}},
  '/api/v1/settings':{control_listen:'127.0.0.1:3243',http_play_port:8000,srt_play_port:9001,
    playlist_name:'AstraX fixture',log_level:'info',epg_enabled:true,epg_source_urls:['https://epg.example.test/feed.xml']},
  '/api/v1/logs':{logs:[{timestamp:time,level:'info',message:'A representative log message for the UI layout check.'}]},
  '/api/v1/certificates/status':{exists:true},
  '/api/v1/users':{users:[user,{username:'qa-viewer',role:'viewer',enabled:true}]},
  '/api/v1/epg/status':{enabled:true,available:true,channel_count:6,programme_count:112,
    snapshot_at:time,last_merge:time,sources:[{status:'fresh',channel_count:6,programme_count:112}],
    output:{configured:false}},
  '/api/v1/api/status':{settings:{enabled:false,port:8443,listen_address:'127.0.0.1',tls:true},status:{running:false,enabled:false}},
  '/api/v1/api/tokens':{tokens:[{id:'token-a',name:'Example integration',scopes:['read'],prefix:'test-0001',created_at:time}]},
  '/api/v1/api/openapi.json':{openapi:'3.1.0',info:{title:'AstraX',version:'fixture'},paths:{
    '/api/v1/status':{get:{summary:'Read status',tags:['Status'],responses:{200:{description:'OK'}}}}}},
};
const views = [
  ['streams','#streamsBody [data-action=edit]',[['#addStreamBtn','#streamDialog']]],
  ['dvb-cards','[data-card-action=settings]',[['[data-card-action=settings]','#cardSettingsDialog']]],
  ['dvb-streams','#dvbStreamTableBody button',[
    ['#addDVBGroupBtn','#dvbGroupDialog'],['#addDVBStreamBtn','#dvbStreamDialog'],['#openDVBScanBtn','#dvb-scan-dialog']]],
  ['softcams','#softcamsBody [data-action=edit]',[['#addSoftcamBtn','#softcamDialog']]],
  ['epg','#epgHealthSources td',[]],
  ['api','#apiTokensBody button',[['#apiTokenNew','#apiTokenCreateDialog']]],
  ['settings','#generateCertBtn',[['#generateCertBtn','#certGenerateDialog'],['#uploadCertBtn','#certUploadDialog']]],
  ['logs','#logsBox',[]],
  ['users','[data-users=create]:enabled',[['[data-users=create]','[data-users=dialog]']]],
  ['account','#changePasswordForm',[]],
];

async function connectFixture(context, page, failures, cardInventory) {
  let mode = 'setup';
  await page.addInitScript(() => {window.EventSource = class {addEventListener() {} close() {}};});
  page.on('pageerror',error => failures.push(error.message));
  await context.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (url.origin !== origin) {failures.push(`Unexpected request origin: ${url.origin}`);return route.abort();}
    const json = (body,status=200) => route.fulfill({status,contentType:'application/json',json:body});
    if (request.method() !== 'GET') {
      failures.push(`Unexpected mutation: ${request.method()} ${path}`);
      return json({error:'No writes in the layout audit'},405);
    }
    if (path === '/favicon.ico') return route.fulfill({status:204});
    if (path === '/' || /^\/[a-z0-9-]+\.(js|css|png|svg)$/.test(path)) {
      const name = path === '/' ? 'index.html' : path.slice(1);
      return route.fulfill({contentType:types[name.split('.').pop()],body:await readFile(new URL(name,web))});
    }
    if (path === '/api/v1/auth/session') {
      return mode === 'dashboard' ? json({authenticated:true,user,csrf_token:'ui-quality-fixture'})
        : json({authenticated:false,setup_pending:mode === 'setup'},401);
    }
    if (path === '/api/v1/epg') return route.fulfill({contentType:'application/xml',body:'<tv />'});
    if (path === '/api/v1/dvb-cards' && cardInventory) {
      const filters = url.searchParams;
      const items = cardInventory.items.filter(item => (!filters.get('status') || item.status === filters.get('status')) &&
        (!filters.get('model') || item.model === filters.get('model')) &&
        (!filters.get('q') || item.model.toLowerCase().includes(filters.get('q').toLowerCase())));
      return json({...cardInventory,items,total:items.length,page:Number(filters.get('page') || 1),limit:Number(filters.get('limit') || 100)});
    }
    if (Object.hasOwn(reads,path)) {
      const data = reads[path];
      return json(data.items ? {...data,page:Number(url.searchParams.get('page') || 1),
        limit:Number(url.searchParams.get('limit') || 100)} : data);
    }
    return json({error:'Not in this fixture'},404);
  });
  return value => {mode = value;};
}

async function inspect(page, surface, selector, actionSize, observations, failures) {
  const area = page.locator(selector);
  await area.waitFor();
  const metrics = await area.evaluate((root,expected) => {
    const isVisible = node => node.checkVisibility({visibilityProperty:true});
    const identify = node => node.id || node.getAttribute('aria-label') || node.name || node.textContent.trim();
    const actions = [...(root.matches('button') ? [root] : []),...root.querySelectorAll('button, a.button-link')]
      .filter(isVisible).map(node => {
      const {width,height} = node.getBoundingClientRect();
      const text = document.createTreeWalker(node, NodeFilter.SHOW_TEXT);
      const range = document.createRange(), lines = new Set();
      while (text.nextNode()) {
        if (!text.currentNode.textContent.trim()) continue;
        range.selectNodeContents(text.currentNode);
        for (const rect of range.getClientRects()) if (rect.width && rect.height) lines.add(Math.round(rect.top));
      }
      return {name:identify(node),width,height,lines:lines.size,clipped:node.scrollWidth > node.clientWidth + 1 ||
        node.scrollHeight > node.clientHeight + 1};
    });
    const unnamed = Array.from(root.querySelectorAll('input:not([type=hidden]), select, textarea'))
      .filter(node => isVisible(node) && !node.getAttribute('aria-label') && !node.getAttribute('aria-labelledby') &&
        !Array.from(node.labels || []).some(label => label.textContent.trim()))
      .map(identify);
    const box = root.getBoundingClientRect();
    return {actionSize:expected,actions,unnamed,pageWidth:document.documentElement.scrollWidth,viewport:innerWidth,
      dialogOverflow:root instanceof HTMLDialogElement &&
        (box.x < -1 || box.right > innerWidth + 1 || box.top < -1 || box.bottom > innerHeight + 1)};
  }, actionSize);
  observations[surface] = metrics;
  if (metrics.pageWidth > metrics.viewport) failures.push(`${surface}: page overflows (${metrics.pageWidth}px)`);
  if (metrics.dialogOverflow) failures.push(`${surface}: dialog extends past the viewport`);
  for (const action of metrics.actions) {
    const matchingHeight = action.height >= actionSize - 0.5 && (action.lines > 1 || action.height <= actionSize + 0.5);
    if (!matchingHeight || action.clipped) {
      failures.push(`${surface}: ${action.name} is ${action.height.toFixed(1)}px (expected ${actionSize}px${action.lines > 1 ? ' or more for wrapped text' : ''})${action.clipped ? ', clipped' : ''}`);
    }
  }
  if (metrics.unnamed.length) failures.push(`${surface}: missing accessible field labels: ${metrics.unnamed.join(', ')}`);
  if (output) await page.screenshot({path:join(output,`${surface}.png`),animations:'disabled'});
}

test('AstraX pages and dialogs have consistent actions and fit desktop and phone layouts', async () => {
  const browser = await chromium.launch({executablePath:process.env.ASTRAX_BROWSER_EXECUTABLE || undefined,headless:true});
  const observations = {}, failures = [];
  if (output) await mkdir(output,{recursive:true});
  try {
    for (const [name,width,height,actionSize] of [['desktop',1280,900,36],['phone',320,720,44]]) {
      const context = await browser.newContext({serviceWorkers:'block',viewport:{width,height}});
      try {
        const page = await context.newPage();
        page.setDefaultTimeout(4500);
        const mode = await connectFixture(context,page,failures);
        const check = (label,selector) => inspect(page,`${name}-${label}`,selector,actionSize,observations,failures);
        for (const auth of ['setup','signin']) {
          mode(auth);
          await page.goto(origin);
          await page.locator(auth === 'setup' ? '#authSetupForm' : '#authLoginForm').waitFor();
          await check(auth,'#authView');
        }
        mode('dashboard');
        await page.goto(origin);
        await page.locator('#dashboard').waitFor();
        if (name === 'desktop') await check('menu','#navTabs');
        else await check('menu-toggle','#menuToggle');
        for (const [tab,ready,dialogs] of views) {
          await page.evaluate(() => scrollTo(0,0));
          const menu = page.locator('#menuToggle');
          if (await menu.isVisible()) {
            await menu.click();
            if (tab === 'streams') await check('menu','#navTabs');
          }
          const panel = `[data-panel="${tab}"]`;
          await page.locator(`#navTabs [data-tab="${tab}"]`).click();
          const state = page.locator(panel).locator(ready).first();
          await state.waitFor({state:'visible'});
          await page.evaluate(() => scrollTo(0,0));
          await check(tab,panel);
          if (tab === 'dvb-streams' && name === 'phone') {
            const position = await page.locator('#dvbBulkBar').evaluate(node => getComputedStyle(node).position);
            if (position === 'sticky' || position === 'fixed') failures.push('phone-dvb-streams: bulk actions overlay the list');
          }
          if (name === 'desktop' && ['streams','softcams'].includes(tab)) {
            const actionsVisible = await state.evaluate(node => {
              const region = node.closest('.table-wrap').getBoundingClientRect(), action = node.getBoundingClientRect();
              return action.left >= region.left - 1 && action.right <= region.right + 1;
            });
            if (!actionsVisible) failures.push(`desktop-${tab}: row actions are hidden at the initial scroll position`);
          }
          for (const [trigger,selector] of dialogs) {
            const opener = page.locator(trigger).first();
            await opener.press('Enter');
            const dialog = page.locator(selector);
            await dialog.waitFor();
            if (selector === '#dvbStreamDialog') await page.getByText('Ready. Review desired configuration before saving.',{exact:true}).waitFor();
            await check(selector.replace(/[^a-zA-Z0-9-]/g,''),selector);
            if (!await dialog.evaluate(node => node.contains(document.activeElement))) failures.push(`${name}-${selector}: initial focus is outside the dialog`);
            await page.keyboard.press('Escape');
            await dialog.waitFor({state:'hidden'});
            // Native close events are delivered after the dialog has been hidden.
            await page.waitForFunction(selector => document.querySelector(selector) === document.activeElement,
              trigger,{timeout:1000}).catch(error => {
              if (error.name !== 'TimeoutError') throw error;
              failures.push(`${name}-${selector}: Escape does not restore opener focus`);
            });
          }
        }
      } finally {await context.close();}
    }
  } finally {
    await browser.close();
    if (output) await writeFile(join(output,'measurements.json'),JSON.stringify({observations,failures},null,2)+'\n');
  }
  assert.deepEqual(failures,[]);
});

test('DVB cards use one-row search, color-coded totals, model artwork and keyboard filters', async () => {
  const browser = await chromium.launch({executablePath:process.env.ASTRAX_BROWSER_EXECUTABLE || undefined,headless:true});
  const tbs = {...card,status:'available',manufacturer:'TurboSight',model:'TurboSight TBS 6916 (Octa DVB-S/S2/S2X)'};
  const hauppauge = {...card,id:'card-b',address:'1.0',device_key:'fixture-b',status:'available',manufacturer:'Hauppauge',
    model:'Hauppauge WinTV-QuadHD-DVB (Silicon Labs Si2168)',delivery_systems:[]};
  const items = [tbs,hauppauge,{...tbs,id:'active',status:'active'},{...hauppauge,id:'busy',status:'busy_external'},
    {...tbs,id:'error',status:'error'}];
  const inventory = {items,total:items.length,summary:{total:5,available:2,active:1,busy_external:1,error:1,offline:0},
    refreshed_at:time,facets:{models:[tbs.model,hauppauge.model],delivery_systems:['dvbs2','dvbc','dvbt2']}};
  const failures = [];
  if (output) await mkdir(output,{recursive:true});
  try {
    for (const width of [1280, 320]) {
      const context = await browser.newContext({serviceWorkers:'block',viewport:{width,height:810}});
      try {
        const page = await context.newPage();
        page.setDefaultTimeout(4500);
        const mode = await connectFixture(context,page,failures,inventory);
        mode('dashboard');
        await page.goto(`${origin}/#dvb-cards?status=available&sort=address&page=1&limit=100`);
        const panel = page.locator('[data-panel="dvb-cards"]');
        const rows = panel.locator('tr[data-card-id]');
        await rows.first().waitFor();
        assert.doesNotMatch(await panel.innerText(), /Last refreshed|Inventory never read/i);
        assert.equal(await panel.locator('select').count(),0,'no dropdowns on the Cards page');
        assert.equal(await rows.count(),2);
        assert.equal(await panel.getByRole('columnheader',{name:'Capability',exact:true}).count(),1);
        const expected = [[tbs.id,'TurboSight TBS 6916','DVB-S/S2/S2X','tbs'],
          [hauppauge.id,'Hauppauge WinTV-quadHD','DVB-T/T2/C','hauppauge']];
        for (const [id,name,capability,brand] of expected) {
          const row = panel.locator(`tr[data-card-id="${id}"]`);
          assert.equal(await row.locator('[data-label=Hardware]').innerText(),name);
          assert.equal(await row.locator('[data-label=Capability]').innerText(),capability);
          await page.waitForFunction(([id,suffix]) => {
            const image = document.querySelector(`[data-card-id="${id}"] [data-label="Hardware"] img`);
            return image?.naturalWidth > 0 && image.getAttribute('src') === `/tuner-${suffix}.svg?v=1`;
          },[id,brand]);
        }
        const [available,active,busy,error] = await panel.locator('#dvbCardsSummary .card').evaluateAll(nodes =>
          nodes.slice(1).map(node => getComputedStyle(node).color.match(/\d+/g).slice(0,3).map(Number)));
        assert.ok(available[2] > available[1] && available[1] > available[0], 'Available is blue');
        assert.ok(active[1] > active[0] && active[1] > active[2], 'Active is green');
        assert.ok(busy[0] > busy[1] && busy[1] > busy[2], 'Externally busy is brown');
        assert.ok(error[0] > 2 * error[1], 'Error/offline is red');

        const search = panel.getByRole('searchbox',{name:'Search cards'});
        const filters = panel.getByRole('button',{name:/^Filters/});
        const [searchBox,filterBox] = await Promise.all([search.boundingBox(),filters.boundingBox()]);
        assert.ok(searchBox.x + searchBox.width < filterBox.x);
        assert.equal(searchBox.y,filterBox.y,'search and filter button share a single row');
        assert.equal(searchBox.height,filterBox.height,'search and filter button are aligned');
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        if (output) await page.screenshot({path:join(output,`cards-${width}.png`),animations:'disabled'});
        await filters.press('Enter');
        const availableFilter = panel.getByRole('button',{name:'Available',exact:true});
        assert.equal(await availableFilter.getAttribute('aria-pressed'),'true','restore the URL filter');
        if (output) await page.screenshot({path:join(output,`cards-${width}-filters.png`),animations:'disabled'});
        await panel.getByRole('button',{name:'TurboSight TBS 6916',exact:true}).press('Enter');
        await page.waitForURL(url => new URLSearchParams(url.hash.split('?')[1]).get('model') === tbs.model);
        await rows.nth(1).waitFor({state:'detached'});
        await page.keyboard.press('Escape');
        assert.equal(await filters.getAttribute('aria-expanded'),'false');
        assert.ok(await filters.evaluate(node => node === document.activeElement));
        await filters.press('Enter');
        await panel.getByRole('button',{name:'Clear filters',exact:true}).click();
        await rows.nth(4).waitFor();
        assert.equal(await filters.getAttribute('aria-expanded'),'true');
        await panel.getByRole('button',{name:'50',exact:true}).click();
        await page.waitForURL(url => new URLSearchParams(url.hash.split('?')[1]).get('limit') === '50');
        await search.fill('quadHD');
        await rows.nth(2).waitFor({state:'detached'});
        assert.equal(await rows.count(),2,'debounced search still narrows the full inventory');
      } finally {await context.close();}
    }
  } finally {await browser.close();}
  assert.deepEqual(failures,[]);
});
