// SPDX-License-Identifier: GPL-2.0-only
export { mount } from './main.jsx';
import { mount } from './main.jsx';
import { managedTransport } from './transport.mjs';
const root = document.getElementById('ferro-root');
if (root) mount(root, managedTransport);
