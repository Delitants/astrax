// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) Delitants

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';

const {chromium} = createRequire(import.meta.url)(process.env.ASTRAX_PLAYWRIGHT_MODULE || 'playwright');
const root = new URL('../../web/', import.meta.url);
const timestamp = '2026-10-24T20:00:00Z';
const assetTypes = {html:'text/html',css:'text/css',js:'text/javascript',svg:'image/svg+xml',png:'image/png'};

test('real app composition gates navigation, controls and account management by role', async () => {
  const browser = await chromium.launch({executablePath:process.env.ASTRAX_BROWSER_EXECUTABLE || undefined,headless:true});
  try {
    for (const role of ['administrator','operator','viewer']) {
      const context = await browser.newContext({serviceWorkers:'block',viewport:{width:1280,height:900}});
      const page = await context.newPage();
      const errors = [], calls = [];
      let runningStreams = 2;
      if (role === 'administrator') await page.clock.install();
      page.on('pageerror',error => errors.push(error.message));
      await page.addInitScript(() => {window.EventSource = class {addEventListener() {} close() {}};});
      let authenticated = false;
      let accounts = [{username:'admin',role:'administrator',enabled:true}];
      await context.route('**/*',async route => {
        const request = route.request(), url = new URL(request.url()), method = request.method();
        if (url.origin !== 'https://astrax.test') return route.abort();
        if (url.pathname === '/favicon.ico') return route.fulfill({status:204});
        if (method === 'GET' && (url.pathname === '/' || /^\/[a-z0-9-]+\.(js|css|svg|png)$/.test(url.pathname))) {
          const name = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
          return route.fulfill({status:200,contentType:assetTypes[name.split('.').pop()],body:await readFile(new URL(name,root))});
        }
        calls.push({path:url.pathname,method});
        const json = (body,status=200) => route.fulfill({status,contentType:'application/json',body:JSON.stringify(body)});
        const session = () => ({authenticated:true,csrf_token:'account-browser-csrf',user:{username:role === 'administrator'?'admin':role,role,enabled:true}});
        if (url.pathname === '/api/v1/auth/session') return authenticated?json(session()):json({authenticated:false,setup_pending:false},401);
        if (url.pathname === '/api/v1/auth/login') {
          assert.equal(request.postDataJSON().username,role === 'administrator'?'admin':role);
          authenticated=true; return json(session());
        }
        if (!authenticated) return json({error:'authentication required'},401);
        if (method !== 'GET') assert.equal(request.headers()['x-astrax-csrf'],'account-browser-csrf');
        if (url.pathname === '/api/v1/users') {
          assert.equal(role,'administrator');
          if (method === 'POST') {const input=request.postDataJSON();assert.equal(input.role,'viewer');assert.equal(input.username,'qa-viewer');accounts.push({username:input.username,role:input.role,enabled:true});return json(accounts.at(-1),201);}
          return json({users:accounts});
        }
        if (url.pathname === '/api/v1/status') return json({version:'0.1.2',build:'Go 1.26.9',uptime_seconds:3661,
          control_endpoint:'127.0.0.1:8080',total_streams:5,enabled_streams:3,running_streams:runningStreams,
          resources:{load_1m:0.25,memory:{used_bytes:2 * 2**30,total_bytes:8 * 2**30}}});
        if (url.pathname === '/api/v1/streams') return json({streams:[]});
        if (url.pathname === '/api/v1/dvb-cards') return json({items:[],total:0,page:1,limit:100,summary:{total:0,available:0,active:0,busy_external:0,error:0,offline:0,disabled:0},refreshed_at:timestamp,refresh_error:'',stale:false,facets:{models:[],delivery_systems:[]}});
        if (url.pathname === '/api/v1/dvb-streams') return json({items:[],total:0,page:1,limit:100,facets:{groups:{},statuses:{},requested_adapters:{},actual_adapters:{},delivery_systems:{},protocols:{}}});
        if (url.pathname === '/api/v1/dvb-groups') return json({groups:[],counts:{all:0,ungrouped:0}});
        if (role !== 'administrator') {errors.push(`unexpected private endpoint: ${method} ${url.pathname}`);return json({error:'forbidden'},403);}
        if (url.pathname === '/api/v1/settings') return json({control_listen:'127.0.0.1:8080'});
        if (url.pathname === '/api/v1/softcams') return json({softcams:[]});
        if (url.pathname === '/api/v1/logs') return json({logs:[]});
        if (url.pathname === '/api/v1/certificates/status') return json({exists:false});
        return json({});
      });
      await page.goto(role === 'viewer' ? 'https://astrax.test/#overview' : 'https://astrax.test/');
      await page.locator('#authLoginForm:visible').waitFor();
      await page.locator('#authLoginForm [name=username]').fill(role === 'administrator'?'admin':role);
      await page.locator('#authLoginForm [name=password]').fill('Synthetic-Passphrase_2026!');
      await page.locator('#authLoginForm button[type=submit]').click();
      await page.locator('#dashboard:visible').waitFor();
      assert.equal(await page.locator('#currentUserLabel').textContent(),role === 'administrator'?'admin':role);
      assert.equal(await page.locator('#navTabs [data-tab=overview], [data-panel=overview]').count(),0);
      await page.waitForURL('https://astrax.test/#streams');
      const header = page.locator('#dashboard > header');
      await header.getByText('0.1.2',{exact:true}).waitFor();
      const dish = header.locator('.dashboard-brand img');
      assert.equal(await dish.count(),1,'show the dish in the top-left dashboard brand');
      assert.equal(await dish.getAttribute('src'),'/astrax-dish.png');
      await page.waitForFunction(() => document.querySelector('.dashboard-brand img')?.naturalWidth > 0);
      const menu = page.locator('#navTabs');
      const signOut = menu.locator('#logoutButton');
      assert.equal(await header.getByRole('button',{name:'Sign out'}).count(),0);
      assert.equal(await menu.locator(':scope > button').last().getAttribute('id'),'logoutButton');
      assert.equal(await signOut.isVisible(),true);
      const icons = await menu.locator('button:visible svg[aria-hidden="true"] use').evaluateAll(nodes =>
        nodes.map(node => node.getAttribute('href')));
      assert.equal(icons.length,await menu.getByRole('button').count(),'every visible menu item should have an icon');
      assert.equal(new Set(icons).size,icons.length,'use a distinct icon for each menu item');
      await page.waitForFunction(() => [...document.querySelectorAll('#navTabs button:not([hidden]) svg')]
        .every(icon => icon.getBBox().width > 0));
      for (const label of ['Server resources','Streams','Version / build','Uptime','CPU load (1m) 0.25',
        'RAM 2.0 / 8.0 GiB','2 running','3 enabled / 5 total','Go 1.26.9','1h 1m 1s']) {
        assert.equal(await header.getByText(label,{exact:true}).isVisible(),true,label);
      }
      const measureHeader = () => header.evaluate(element => {
        const cards = [...element.querySelectorAll('.server-stat')].map(card => card.getBoundingClientRect());
        const brand = element.querySelector('.dashboard-brand').getBoundingClientRect();
        const logo = element.querySelector('.brand-dish').getBoundingClientRect();
        const dashboard = element.closest('#dashboard');
        const sidebar = dashboard.querySelector('#navTabs').getBoundingClientRect();
        const panel = dashboard.querySelector('.panel.active').getBoundingClientRect();
        return {
          height: element.getBoundingClientRect().height,
          rows: new Set(cards.map(card => card.top)).size,
          spareWidth: element.querySelector('.topbar-actions').getBoundingClientRect().left - cards.at(-1).right,
          logoWidth: logo.width,
          brandOffset: brand.left + brand.width / 2 - (sidebar.left + sidebar.width / 2),
          statsOffset: cards[0].left - panel.left,
        };
      });
      const desktopHeader = await measureHeader();
      assert.ok(desktopHeader.logoWidth >= 48, 'the desktop logo should be at least 48 px wide');
      assert.ok(Math.abs(desktopHeader.brandOffset) < 1, 'center the brand over the sidebar');
      assert.ok(Math.abs(desktopHeader.statsOffset) < 1, 'start Server resources at the main panel edge');
      assert.ok(desktopHeader.height <= 50, `header should fit in a compact desktop row (got ${desktopHeader.height}px)`);
      assert.equal(desktopHeader.rows,1);
      assert.ok(desktopHeader.spareWidth >= 24,'stat blocks should size to their contents');
      if (role === 'administrator') {
        await page.setViewportSize({width:1024,height:768});
        const narrowed = await measureHeader();
        assert.ok(Math.abs(narrowed.brandOffset) < 1 && Math.abs(narrowed.statsOffset) < 1,
          'keep both columns aligned when the stat blocks wrap');
        await page.setViewportSize({width:1280,height:900});
      }
      assert.doesNotMatch(await header.innerText(),/Management:|Configured HTTP|127\.0\.0\.1|softcam/i);
      assert.equal(calls.some(call => call.path === '/api/v1/adapters'),false);
      assert.equal(await page.locator('#navTabs [data-tab=users]').isVisible(),role === 'administrator');
      await page.locator('#navTabs [data-tab=streams]').click();
      assert.equal(await page.locator('#addStreamBtn').isVisible(),role === 'administrator');
      await Promise.all([page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/dvb-streams'),page.locator('#navTabs [data-tab=dvb-streams]').click()]);
      assert.equal(await page.locator('#addDVBStreamBtn').isVisible(),role === 'administrator');
      if (role === 'administrator') {
        runningStreams = 3;
        await page.clock.fastForward(11_000);
        await header.getByText('3 running',{exact:true}).waitFor();
        await page.locator('#navTabs [data-tab=users]').click();
        await page.locator('[data-users=create]:enabled').waitFor();
        await page.locator('[data-users=create]').click();
        await page.locator('[data-users=dialog][open]').waitFor();
        await page.locator('[data-users=username]').fill('qa-viewer');
        assert.equal(await page.locator('[data-users=role]').inputValue(),'viewer');
        await page.locator('[data-users=password]').fill('Synthetic-Passphrase_2026!');
        await page.locator('[data-users=password-confirm]').fill('Synthetic-Passphrase_2026!');
        await page.locator('[data-users=form] button[type=submit]').click();
        await page.locator('[data-users=list]').getByText('qa-viewer',{exact:true}).waitFor();
        assert.equal(accounts.length,2);
        await page.setViewportSize({width:390,height:844});
        assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth),true);
        await page.setViewportSize({width:320,height:720});
        const phoneHeader = await measureHeader();
        assert.ok(phoneHeader.logoWidth >= 40, 'keep the larger logo on phones');
        assert.ok(Math.abs(phoneHeader.statsOffset) < 1, 'phone stats share the content edge');
        assert.equal(await signOut.isVisible(),false);
        await page.locator('#menuToggle').click();
        assert.equal(await signOut.isVisible(),true);
        const [exitBox,accountBox] = await Promise.all([signOut.boundingBox(),menu.locator('[data-tab=account]').boundingBox()]);
        assert.ok(exitBox.height >= 42,'keep a usable touch target');
        assert.ok(exitBox.y >= accountBox.y + accountBox.height,'Sign out should sit below the navigation items');
        assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth <= innerWidth),true);
        await page.locator('#menuToggle').click();
      } else {
        assert.equal(await page.locator('#openDVBScanBtn').isVisible(),false);
        assert.equal(await page.locator('#addDVBGroupBtn').isVisible(),false);
        await page.goto('https://astrax.test/#settings');
        await page.locator('#dashboard:visible').waitFor();
        await page.waitForURL('https://astrax.test/#streams');
        assert.equal(await page.locator('[data-panel=settings]').isVisible(),false);
      }
      if (await page.locator('#menuToggle').isVisible()) await page.locator('#menuToggle').click();
      await page.locator('#navTabs [data-tab=account]').click();
      assert.equal(await page.locator('#changePasswordForm').isVisible(),true);
      assert.equal(await page.locator('#accountRole').textContent(),role[0].toUpperCase()+role.slice(1));
      assert.deepEqual(errors,[]);
      await context.close();
    }
  } finally {await browser.close();}
});
