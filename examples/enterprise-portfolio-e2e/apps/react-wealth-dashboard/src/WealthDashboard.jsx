import _ from 'lodash';
import marked from 'marked';

export function renderClientBanner(tpl, data) {
  return _.template(tpl)(data);
}

export function renderPortfolioDisclaimer(markdownText) {
  return marked(markdownText);
}
