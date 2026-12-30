// Synthetic UI regression; no live inventory is changed.
import { chromium, expect } from '@playwright/test';
import { newContext } from './browser.mjs';
import { routeFixtures } from './fixtures.mjs';
const browser=await chromium.launch({headless:true,channel:process.env.PLAYWRIGHT_CHANNEL});
try {
 const context=await newContext(browser,{viewport:{width:1536,height:1050}});await routeFixtures(context);
 const item=(id,changes={})=>({componentId:id,packageName:id,version:'1.0',purl:`pkg:npm/${id}@1.0`,ecosystem:'npm',license:'MIT',assetId:'app',assetName:'Kanra',bomTypes:['SBOM'],bomEvidenceState:'SUPPORTED',isEol:false,eolDate:null,criticalCveCount:0,highCveCount:0,mediumCveCount:0,lowCveCount:0,totalCveCount:0,correlationState:'NO_MATCH',riskLevel:'NONE',findingCount:0,criticalFindingCount:0,highFindingCount:0,directDependencyKeys:[],...changes});
 await context.route('**/api/bom/components?*',route=>route.fulfill({json:[item('selected-package',{isEol:true,eolDate:'2025-01-01'}),item('ruled-out-package',{correlationState:'NOT_APPLICABLE',bomEvidenceState:'CONFLICTING',eolDate:'2028-01-01'}),item('pending-package',{correlationState:'NOT_EVALUATED',bomEvidenceState:null})]}));
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto((process.env.E2E_BASE_URL??'http://127.0.0.1:5173')+'/inventory/bom-components?tab=components',{waitUntil:'networkidle'});
 await expect(page.getByRole('button',{name:'selected-package',exact:true})).toBeVisible();
 await expect(page.locator('.inventory-component-stats > .panel')).toHaveCount(4);
 for(const label of ['BOM-mapped Components','AI/ML Libraries','Crypto Libraries','Show package intelligence']) await expect(page.getByText(label,{exact:true})).toHaveCount(0);
 const search=page.getByPlaceholder('Filter component name…');expect((await search.boundingBox()).width).toBeLessThanOrEqual(300);
 const openFilter=async label=>{
   const control=page.getByLabel(`Filter ${label}`,{exact:true});
   await control.scrollIntoViewIfNeeded();
   await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
   await control.click();
 };
 await openFilter('Correlation');await page.getByRole('group',{name:'Correlation filter options'}).getByRole('checkbox',{name:'No match',exact:true}).check();
 await expect(page.getByRole('button',{name:'pending-package',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'ruled-out-package',exact:true})).toBeVisible();
 await openFilter('BOM Evidence');await page.getByRole('group',{name:'BOM Evidence filter options'}).getByRole('checkbox',{name:'Supported',exact:true}).check();
 await expect(page.getByRole('button',{name:'ruled-out-package',exact:true})).toHaveCount(0);
 await openFilter('EOL');await page.getByRole('group',{name:'EOL filter options'}).getByRole('checkbox',{name:'EOL',exact:true}).check();
 await expect(page.getByRole('button',{name:'selected-package',exact:true})).toBeVisible();await page.keyboard.press('Escape');
 await page.getByRole('button',{name:'Clear filters',exact:true}).click();
 await expect(page.getByRole('button',{name:'pending-package',exact:true})).toBeVisible();
 await expect(page.getByRole('button',{name:'ruled-out-package',exact:true})).toBeVisible();
 await page.screenshot({path:'/tmp/bom-grid-filters.png',fullPage:true});expect(errors).toEqual([]);
 console.log('BOM grid passed: four scorecards, compact search, removed intelligence toggle, combined column filters and reset.');
} finally {await browser.close();}
