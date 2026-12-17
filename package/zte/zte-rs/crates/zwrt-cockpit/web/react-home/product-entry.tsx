// SPDX-License-Identifier: GPL-2.0-only
import { useEffect } from 'react';
import { createRoot } from 'react-dom/client';
import { atPageReady, registerShellWorker } from './browser';
import { NAVIGATION, productScreen, type ProductScreen } from './navigation';
import { ProductPages } from './ProductPages';

function ProductEntry({ page }: { page: ProductScreen }) {
  useEffect(() => {
    const legacySettings = /^\/settings(?:\/|\.html)?$/.test(location.pathname);
    const requested = location.hash.slice(1) || (legacySettings ? 'lan' : '');
    if (/^[a-z]+$/.test(requested)) document.getElementById(requested)?.scrollIntoView();
  }, []);
  return <ProductPages page={page} />;
}

atPageReady(() => {
  const root = document.getElementById('react-product-root') ?? document.getElementById('react-settings-root');
  const page = productScreen(location.pathname);
  if (!root || !page) return;
  document.title = 'FerroOS · ' + NAVIGATION[page].title;
  createRoot(root).render(<ProductEntry page={page} />);
  registerShellWorker();
});
