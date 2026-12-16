// Synthetic finding automation UI checks; no live tenant data or jobs are changed.
import { chromium, expect } from '@playwright/test';
import { newContext } from './browser.mjs';
import { routeFixtures } from './fixtures.mjs';
const browser=await chromium.launch({headless:true,channel:process.env.PLAYWRIGHT_CHANNEL});
try {
 const context=await newContext(browser,{viewport:{width:1536,height:1050}});await routeFixtures(context);
 let policies=[];let executions=0;
 await context.route('**/api/finding-automation/**',async route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path.endsWith('/scope-options'))return route.fulfill({json:{assets:[{id:'host-one',name:'Host one',type:'HOST'}],applications:[{id:'app-one',name:'Application one'}],software:[],bomSources:[]}});
  if(path.endsWith('/policies') && request.method()==='GET')return route.fulfill({json:policies});
  if(path.endsWith('/policies') && request.method()==='POST') {const config=request.postDataJSON();policies=[{id:'policy-one',name:config.name,enabled:config.enabled,revision:1,config,next_run_at:null}];return route.fulfill({json:{id:'policy-one'}});}
  if(path.endsWith('/execute')){executions++;expect(request.postDataJSON().requestKey).toBeTruthy();return route.fulfill({json:{id:'run-one'}});}
  if(path.endsWith('/runs'))return route.fulfill({json:executions?[{id:'run-one',policy_name:'Tenant SBOM policy',policy_revision:1,trigger:'MANUAL',status:'QUEUED',total:0,processed:0,created:0,updated:0,reopened:0,unchanged:0,skipped:0,investigated:0}]:[]});
  if(path.endsWith('/preview'))return route.fulfill({json:[]});
  return route.fulfill({json:[]});
 });
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto('http://127.0.0.1:5173/configurations/auto-findings',{waitUntil:'networkidle'});
 await expect(page.getByText('No finding automation policies configured.')).toBeVisible();
 await page.getByRole('button',{name:'+ New Auto Investigation Rule'}).click();
 await page.getByLabel('Rule name',{exact:true}).fill('Tenant SBOM policy');
 await page.getByLabel('Create ServiceNow incident',{exact:true}).check();
 await page.getByLabel('Scheduled reconciliation').check();
 await page.getByRole('button',{name:'+ Add Condition',exact:true}).click();
 for(const name of ['Description','Severity','CVSS Score','EPSS Score','Exploit Available','In CISA KEV','Patch Available','Attack Vector','Attack Complexity'])await expect(page.getByRole('menuitem',{name,exact:true})).toBeVisible();
 await page.getByRole('menu',{name:'CVE criteria fields'}).screenshot({path:'/tmp/cve-criteria-menu.png'});
 await page.getByRole('menuitem',{name:'CVSS Score',exact:true}).click();
 await expect(page.getByLabel('Asset scope')).toBeVisible();
 await expect(page.getByLabel('Application scope')).toBeVisible();
 await expect(page.getByLabel('SBOM scope')).toBeVisible();
 await page.evaluate(() => { window.scrollTo(0, 0); });
 await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
 await page.screenshot({path:'/tmp/auto-investigation-rule-form.png',fullPage:true});
 await page.getByRole('button',{name:'Create Rule',exact:true}).click();
 await expect(page.getByText('Investigate, then create findings · Revision 1')).toBeVisible();
 await page.getByRole('button',{name:'Execute Now',exact:true}).click();
 await expect(page.getByText('Run queued. You can leave this page while it runs.')).toBeVisible();
 await expect(page.getByRole('cell',{name:'QUEUED',exact:true})).toBeVisible();
 expect(executions).toBe(1);expect(errors).toEqual([]);
 await page.screenshot({path:'/tmp/finding-automation.png',fullPage:true});
 console.log('Finding automation policy save and queued execution verified.');
} finally {await browser.close();}
