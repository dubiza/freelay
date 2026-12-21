import { describe, expect, it } from "vitest";
import {
  TRANSPARENT_1X1_GIF_DATA_URI,
  cleanTrackingUrl,
  stripEmailTrackers,
} from "../src/services/tracker-stripper";

describe("Tracker Protection (spy pixels, CSS beacons, UTM & static redirects)", () => {
  it("strips Layer 1 known ESP domains and CNAME-aliased open-pixel paths", async () => {
    const html = `
      <div>
        <p>Hello!</p>
        <img src="https://u123.ct.sendgrid.net/wf/open?upn=abc123def456" alt="">
        <img src="https://company.us1.list-manage.com/track/open.php?u=123&amp;id=456">
        <img src="https://email.brand.example/wf/open?upn=customCnameToken">
        <img src="https://links.shop.example/o/eJw9zEEKwyAQBdCreBWyM8ZmM">
        <img src="https://www.google-analytics.com/collect?v=1&amp;t=event">
        <img src="https://r.awstrack.me/I0/0100018a/12345">
      </div>
    `;

    const result = await stripEmailTrackers({ html, mode: "full" });
    expect(result.stats.pixelsStripped).toBe(6);
    expect(result.html).not.toContain("sendgrid.net");
    expect(result.html).not.toContain("list-manage.com");
    expect(result.html).not.toContain("email.brand.example/wf/open");
    expect(result.html).not.toContain("links.shop.example/o/eJw");
    expect(result.html).not.toContain("google-analytics.com/collect");
    expect(result.html).not.toContain("awstrack.me/I0/");
    expect(result.html).toContain("<p>Hello!</p>");
  });

  it("uses Layer 2 DOM/CSS + URL-entropy heuristics and neutralizes safely", async () => {
    const html = `
      <div>
        <img width="1" height="1" src="https://metrics.vendor.example/beacon?id=abcdef1234567890abcdef1234567890" srcset="https://metrics.vendor.example/beacon?r=2 2x">
        <img style="display:none" src="https://cdn.vendor.example/img/aB3dE5fG7hI9jK1lM3nO5pQ7rS9t">
        <img style="opacity:0; width:1px; height:1px" src="https://stats.vendor.example/pixel.gif?mid=999">
      </div>
    `;

    const result = await stripEmailTrackers({ html, mode: "full" });
    expect(result.stats.pixelsStripped).toBe(3);
    // Layout-bearing 1x1 pixel gets swapped to inline transparent GIF with srcset removed.
    expect(result.html).toContain(`src="${TRANSPARENT_1X1_GIF_DATA_URI}"`);
    expect(result.html).not.toContain("srcset=");
    // Hidden pixels are completely removed from the DOM.
    expect(result.html).not.toContain("cdn.vendor.example");
    expect(result.html).not.toContain("stats.vendor.example");
  });

  it("preserves cid:, data:, static spacer GIFs, visible hero images, and small UI icons", async () => {
    const html = `
      <div>
        <img src="cid:logo-123@vendor.example.org" width="1" height="1">
        <img src="data:image/png;base64,iVBORw0KGgo=" width="1" height="1">
        <img src="https://cdn.vendor.example/assets/spacer.gif" width="1" height="1">
        <img src="https://cdn.vendor.example/assets/hero.jpg?v=2&amp;width=600" width="600" height="200" alt="Hero">
        <img src="https://cdn.vendor.example/icons/twitter.png" width="24" height="24" alt="Twitter">
      </div>
    `;

    const result = await stripEmailTrackers({ html, mode: "full" });
    expect(result.stats.pixelsStripped).toBe(0);
    expect(result.html).toContain("cid:logo-123@vendor.example.org");
    expect(result.html).toContain("data:image/png;base64,iVBORw0KGgo=");
    expect(result.html).toContain("assets/spacer.gif");
    expect(result.html).toContain("assets/hero.jpg?v=2&amp;width=600");
    expect(result.html).toContain("icons/twitter.png");
  });

  it("strips CSS background-image, legacy background attributes, tracking stylesheets, and preserves '>' combinators", async () => {
    const html = `
      <html>
        <head>
          <link rel="stylesheet" href="https://u123.ct.sendgrid.net/wf/open?upn=sheet1">
          <link rel="stylesheet" href="https://cdn.vendor.example/styles/email.css">
          <style>
            @import url("https://tracker.vendor.example/pixel?eid=1234567890abcdef1234567890");
            table > tr > td.hero { color: #111; background-image: url("https://email.brand.example/track/open.php?u=1&id=2"); }
            .keep { background-image: url("https://cdn.vendor.example/bg/pattern.png"); }
          </style>
        </head>
        <body>
          <table>
            <tr>
              <td background="https://tracker.vendor.example/open?mid=42" style="background-image: url('https://links.shop.example/wf/open?upn=xyz'); color: red;">Hi</td>
            </tr>
          </table>
        </body>
      </html>
    `;

    const result = await stripEmailTrackers({ html, mode: "full" });
    expect(result.stats.pixelsStripped).toBe(5);
    expect(result.html).not.toContain("sendgrid.net/wf/open?upn=sheet1");
    expect(result.html).toContain("cdn.vendor.example/styles/email.css");
    expect(result.html).not.toContain("@import");
    expect(result.html).toContain("table > tr > td.hero");
    expect(result.html).not.toContain("&gt;");
    expect(result.html).toContain("background-image: none");
    expect(result.html).toContain("color: red;");
    expect(result.html).toContain("cdn.vendor.example/bg/pattern.png");
    expect(result.html).not.toContain('background="https://tracker.vendor.example');
  });

  it("cleans UTM/ad/CRM params and unwraps known static redirects in HTML and plain text without breaking auth links", async () => {
    const html = `
      <a href="https://www.google.com/url?q=https%3A%2F%2Fexample.com%2Farticle%3Fid%3D42%26utm_source%3Dnewsletter%26fbclid%3Dabc%23top">Article</a>
      <a href="https://nam01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fdocs.example.com%2Fguide%3Fgclid%3D999%26mc_eid%3Ddeadbeef">SafeLink</a>
      <a href="https://l.facebook.com/l.php?u=https%3A%2F%2Fblog.example.com%2Fpost%3F_hsenc%3Dfoo%26mkt_tok%3Dbar">FB</a>
      <a href="https://urldefense.proofpoint.com/v2/url?u=https-3A__news.example.com_story-3Futm-5Fmedium-3Demail&amp;d=Dw">Proofpoint</a>
      <a href="https://auth.example.com/verify?token=secret123&amp;state=xyz&amp;utm_source=transactional">Verify</a>
      <a href="mailto:hello@example.com?subject=Hi">Email</a>
    `;
    const text =
      "Check out (https://example.com/page?id=7&utm_campaign=fall&gclid=123#sec). " +
      "Also see https://www.google.com/url?q=https%3A%2F%2Fwiki.example.org%2Fwiki%2FFoo_(bar)%3Futm_source%3Dx.";

    const result = await stripEmailTrackers({ html, text, mode: "full" });
    expect(result.html).toContain('href="https://example.com/article?id=42#top"');
    expect(result.html).toContain('href="https://docs.example.com/guide"');
    expect(result.html).toContain('href="https://blog.example.com/post"');
    expect(result.html).toContain('href="https://news.example.com/story"');
    expect(result.html).toContain('href="https://auth.example.com/verify?token=secret123&amp;state=xyz"');
    expect(result.html).toContain('href="mailto:hello@example.com?subject=Hi"');

    expect(result.text).toContain("(https://example.com/page?id=7#sec).");
    expect(result.text).toContain("https://wiki.example.org/wiki/Foo_(bar).");

    expect(result.stats.redirectsUnwrapped).toBe(5);
    expect(result.stats.paramsStripped).toBeGreaterThanOrEqual(10);
    expect(result.stats.linksCleaned).toBe(7);
  });

  it("respects disabled and pixels_only modes", async () => {
    const html = `
      <img src="https://u123.ct.sendgrid.net/wf/open?upn=abc">
      <a href="https://example.com/?utm_source=test">Link</a>
    `;
    const text = "Visit https://example.com/?utm_medium=email";

    const disabled = await stripEmailTrackers({ html, text, mode: "disabled" });
    expect(disabled.html).toBe(html);
    expect(disabled.text).toBe(text);
    expect(disabled.stats).toEqual({
      pixelsStripped: 0,
      paramsStripped: 0,
      redirectsUnwrapped: 0,
      linksCleaned: 0,
    });

    const pixelsOnly = await stripEmailTrackers({ html, text, mode: "pixels_only" });
    expect(pixelsOnly.stats.pixelsStripped).toBe(1);
    expect(pixelsOnly.stats.paramsStripped).toBe(0);
    expect(pixelsOnly.html).not.toContain("sendgrid.net");
    expect(pixelsOnly.html).toContain("utm_source=test");
    expect(pixelsOnly.text).toBe(text);
  });

  it("fails open on malformed URLs", () => {
    const malformed = cleanTrackingUrl("http://[::1]:bad/url?utm_source=x");
    expect(malformed.changed).toBe(false);
    expect(malformed.url).toBe("http://[::1]:bad/url?utm_source=x");
  });
});
