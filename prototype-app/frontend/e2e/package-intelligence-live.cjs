// Live disposable-fixture journey. Never point this at production/customer data.
const { chromium, expect } = require('@playwright/test');
const fs = require('node:fs');
const out=process.env.PACKAGE_E2E_OUTPUT || '/tmp/package-intelligence-e2e';
if(!process.env.PACKAGE_E2E_FIXTURE) throw Error('PACKAGE_E2E_FIXTURE must point to an isolated fixture JSON file');
fs.mkdirSync(out,{recursive:true});
const meta=JSON.parse(fs.readFileSync(process.env.PACKAGE_E2E_FIXTURE,'utf8'));
if(!meta.uiBase || !meta.browserComponentId) throw Error('Fixture requires uiBase and browserComponentId');
(async()=>{
 const browser=await chromium.launch({headless:true,...(process.env.PACKAGE_E2E_CHROME ? {executablePath:process.env.PACKAGE_E2E_CHROME} : {})});
 const checks=[];
 try {
  for(const theme of ['light','dark']) {
   const context=await browser.newContext({viewport:{width:1440,height:1000}});
   await context.addInitScript(theme=>localStorage.setItem('scoutai-theme',theme),theme);
   const page=await context.newPage();const errors=[],featureFailures=[],outbound=[];
   page.on('pageerror',error=>errors.push(error.message));
   page.on('request',request=>{if(new URL(request.url()).hostname==='api.deps.dev')outbound.push(request.url());});
   page.on('response',response=>{if(response.url().includes('/package-intelligence/')&&response.status()>=400)featureFailures.push(response.status()+' '+new URL(response.url()).pathname);});
   await page.goto(meta.uiBase+'/inventory/bom-components',{waitUntil:'networkidle'});
   await expect(page.getByRole('heading',{name:'BOM Components',exact:true})).toBeVisible({timeout:30000});
   const coverageResponse=page.waitForResponse(response=>response.url().endsWith('/package-intelligence/components/statuses')&&response.status()===200);
   await page.getByRole('checkbox',{name:'Show package intelligence'}).check();
   const statuses=await (await coverageResponse).json();const rowState=statuses.find(row=>row.componentId===meta.browserComponentId)?.state;
   if(!rowState)throw Error('React coverage row missing');
   await page.getByRole('combobox',{name:'Package enrichment status'}).selectOption(rowState);
   const fixture=page.getByRole('row').filter({hasText:'Package browser verification'});
   await expect(fixture).toHaveCount(1);
   await fixture.getByText('react',{exact:true}).click();
   const summary=page.locator('summary').filter({hasText:/^Package intelligence$/});
   await expect(summary).toBeVisible();await summary.focus();await page.keyboard.press('Enter');
   await expect(page.getByRole('button',{name:'Refresh package evidence'})).toBeVisible();
   await page.getByRole('button',{name:'Refresh package evidence'}).click();
   const evidence=page.locator('section[aria-label^="Package evidence pkg:npm/react@18.2.0"]');
   await expect(evidence.locator('.status-pill')).toHaveText(/enriched|partial/i,{timeout:60000});
   await expect(evidence.getByText('MIT',{exact:true}).first()).toBeVisible();
   await expect(evidence.getByRole('link',{name:'View source response'})).toHaveAttribute('href',/https:\/\/api\.deps\.dev\/v3\/systems\/NPM\/packages\/react\/versions\/18.2.0/);
   await evidence.locator('summary').filter({hasText:/^Upstream dependencies$/}).click();
   const explore=evidence.getByRole('button',{name:'Explore dependency graph'});
   const graphAvailable=await explore.count()>0;
   if(graphAvailable) {
    await explore.click();await expect(page.getByRole('region',{name:'Package dependency graph',exact:true})).toBeVisible();
    await page.getByRole('button',{name:'Upstream resolution',exact:true}).click();
    await expect.poll(()=>page.locator('.package-dependency-graph .react-flow__node').count()).toBeGreaterThan(1);
   }
   await page.screenshot({path:`${out}/bom-package-${theme}.png`,fullPage:true});
   await page.getByRole('button',{name:/^Vulnerabilities \(/}).click();
   await expect(page.locator('summary').filter({hasText:/^Package intelligence$/})).toHaveCount(0);
   await page.getByRole('button',{name:'Overview',exact:true}).click();
   await expect(page.locator('summary').filter({hasText:/^Package intelligence$/})).toBeVisible();
   await page.getByRole('button',{name:/Back to BOM Components/}).click();
   await expect(page.getByRole('checkbox',{name:'Show package intelligence'})).toBeChecked();
   await expect(page.getByRole('combobox',{name:'Package enrichment status'})).toHaveValue(rowState);
   await page.goto(meta.uiBase+'/inventory/software-identities',{waitUntil:'networkidle'});
   await expect(page.getByRole('combobox',{name:'Package evidence coverage'})).toBeVisible({timeout:30000});
   await page.getByRole('combobox',{name:'Package evidence coverage'}).selectOption('package-enriched');
   await expect(page.getByRole('link',{name:/^react(?: \(npm\))?$/}).first()).toBeVisible();
   await page.getByRole('link',{name:/^react(?: \(npm\))?$/}).first().click();
   const infraSummary=page.locator('summary').filter({hasText:/^Package intelligence$/});await expect(infraSummary).toBeVisible();await infraSummary.click();
   await expect(page.locator('section[aria-label^="Package evidence pkg:npm/react@18.2.0"] .status-pill')).toHaveText(/enriched|partial/i);
   await page.screenshot({path:`${out}/infra-package-${theme}.png`,fullPage:true});
   await page.setViewportSize({width:390,height:844});await expect(page.locator('#app-sidebar')).toBeHidden();
   const packageBox=await page.locator('.package-intelligence-panel').boundingBox();
   if(!packageBox || packageBox.x+packageBox.width>391) throw Error('Package evidence exceeds narrow viewport');
   await page.screenshot({path:`${out}/infra-package-${theme}-narrow.png`,fullPage:true});
   if(errors.length||featureFailures.length||outbound.length)throw Error(JSON.stringify({theme,errors,featureFailures,outbound}));
   checks.push({theme,bom:'passed',infra:'passed',graph:graphAvailable?'rendered':'not available',overviewOnly:'passed',backContext:'passed',directProviderBrowserRequests:outbound.length});
   await context.close();
  }
  fs.writeFileSync(`${out}/browser-results.json`,JSON.stringify({status:'PASS',checks},null,2));console.log(JSON.stringify({status:'PASS',checks}));
 }catch(error){fs.writeFileSync(`${out}/browser-results.json`,JSON.stringify({status:'FAIL',error:String(error)},null,2));console.error(error);process.exitCode=1;}
 finally{await browser.close();}
})();
