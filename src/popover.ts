import { mount } from 'svelte';
import { platformClass } from './ui-state';
import './style.css';
import Popover from './Popover.svelte';

document.documentElement.classList.add(platformClass(navigator.userAgent), 'is-popover');
mount(Popover, { target: document.getElementById('app')! });
