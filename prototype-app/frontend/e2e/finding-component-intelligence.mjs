// Synthetic browser regression; API requests are fulfilled locally by fixtures.
import { chromium, expect } from '@playwright/test';
import { newContext } from './browser.mjs';
import { routeFixtures } from './fixtures.mjs';
import { findings } from './findings-fixtures.mjs';
const browser=await chromium.launch({headless:true,channel:process.env.PLAYWRIGHT_CHANNEL});
try {
  const context=await newContext(browser,{viewport:{width:1536,height:1100}});
  await routeFixtures(context);
  const exposures=['one','two'].map((id,index)=>({componentId:id,version:index?'13.0.6':'7.2.3',purl:`pkg:npm/glob@${index?'13.0.6':'7.2.3'}`,vulnerabilityId:id,externalId:`CVE-2026-${index+1000}`,severity:'MEDIUM',state:'AFFECTED',lastEvaluatedAt:null}));
  const finding={...findings[0],id:'grouped-fixture',displayId:'F-INTEL',componentId:'one',scope:'APPLICATION_COMPONENT',packageName:'glob',assetName:'Kanra',assetIdentifier:'urn:kanra',assetType:'APPLICATION',exposures};
  await context.route('**/api/assets',route=>route.fulfill({json:[{id:'app',name:'Kanra',identifier:'urn:kanra',type:'APPLICATION',businessCriticality:'HIGH',state:'ACTIVE'}]}));
  await context.route('**/api/bom/application-risk',route=>route.fulfill({json:[{assetId:'app',assetName:'Kanra',assetIdentifier:'urn:kanra',businessCriticality:'HIGH',bomTypes:['SBOM'],totalComponents:2,vulnerableComponents:2,eolComponents:0,criticalCveCount:0,highCveCount:0,mediumCveCount:2,lowCveCount:0,totalCveCount:2,riskScore:4,riskLevel:'MEDIUM',lastIngestedAt:null,findingCount:1}]}));
  const hostRequests=[];
  await context.route('**/api/assets/hosts/**',route=>{hostRequests.push(route.request().url());return route.fulfill({status:404,json:{message:'Application is not a host'}});});
  await context.route('**/api/findings/F-INTEL',route=>route.fulfill({json:finding}));
  await context.route('**/api/bom/components/*',route=>{
    const id=new URL(route.request().url()).pathname.split('/').pop();const exposure=exposures.find(e=>e.componentId===id);
    return route.fulfill({json:{componentId:id,packageName:'glob',version:exposure?.version,assetId:'app',assetName:'Kanra',purl:exposure?.purl,ecosystem:'npm',isEol:false,cves:[{externalId:exposure?.externalId,applicabilityState:'APPLICABLE'}]}});
  });
  await context.route('**/api/package-intelligence/**',route=>{
    const id=new URL(route.request().url()).pathname.split('/').pop();
    return route.fulfill({json:[{componentId:id,state:'PUBLISHED',snapshotId:'snapshot-'+id,evidence:{version:{isDeprecated:true,deprecatedReason:'Use a maintained release.',attestations:[{verified:true}]},upgradeCandidates:[{versionKey:{system:'NPM',name:'glob',version:'14.0.6'}}]}}]});
  });
  const cves=new Set();
  await context.route('**/api/fix-intelligence/context?*',route=>{
    const cve=new URL(route.request().url()).searchParams.get('cveId');cves.add(cve);
    return route.fulfill({json:{cveId:cve,assetId:'app',fixes:[{fixId:'shared',displayId:'FIX-SHARED',title:'Upgrade glob',fixType:'PATCH',status:'ACTIVE',severity:'MEDIUM',cveIds:exposures.map(e=>e.externalId),assetStatus:null}]}});
  });
  const page=await context.newPage();const errors=[];page.on('pageerror',error=>errors.push(error.message));
  await page.goto((process.env.E2E_BASE_URL??'http://127.0.0.1:5173')+'/findings/F-INTEL',{waitUntil:'networkidle'});
  const recommendations=page.getByRole('region',{name:'Remediation options'});
  await expect(recommendations.getByRole('link',{name:'Investigate glob@14.0.6'})).toHaveCount(1);
  await expect(recommendations.getByText('Choose a maintained replacement')).toBeVisible();
  await expect(recommendations).toHaveCount(1);
  await expect(page.getByRole('region',{name:'Remediation recommendation'})).toHaveCount(0);
  await expect(page.getByText('Review upstream repository practices',{exact:true})).toHaveCount(0);
  await expect(page.getByText('Verify replacement provenance',{exact:true})).toHaveCount(0);
  await expect(page.getByRole('link',{name:'Upgrade glob',exact:true})).toHaveCount(1);
  await expect(page.getByText('Version / CVE exposures',{exact:true})).toBeVisible();
  await expect(page.getByText('Reference vulnerability',{exact:true})).toHaveCount(0);
  expect([...cves].sort()).toEqual(exposures.map(e=>e.externalId).sort());
  await page.screenshot({path:'/tmp/finding-component-intelligence.png',fullPage:true});
  await page.getByRole('button',{name:/Affected Assets/}).click();
  const appLink=page.getByRole('link',{name:'Kanra',exact:true});
  await expect(appLink).toHaveAttribute('href','/inventory/applications/app?returnTo=%2Ffindings%2FF-INTEL');
  await appLink.click();
  await expect(page.getByRole('heading',{name:'Kanra',exact:true})).toBeVisible();
  await expect(page.getByText(/Host asset not found/)).toHaveCount(0);
  expect(hostRequests).toEqual([]);
  await page.screenshot({path:'/tmp/kanra-application-navigation.png',fullPage:true});
  await page.getByRole('button',{name:'← Back',exact:true}).click();
  await expect(page).toHaveURL(/\/findings\/F-INTEL$/);
  expect(errors).toEqual([]);
  console.log('Finding component intelligence passed: scoped recommendations, shared candidate, all-CVE fixes, no representative-CVE panel.');
} finally {await browser.close();}
