import { mount } from 'svelte';
import './style.css';
import OfflinePhotos from './OfflinePhotos.svelte';
import { platformClass } from './ui-state';

document.documentElement.setAttribute('data-theme', 'dark');
document.documentElement.classList.add(platformClass(navigator.userAgent));
mount(OfflinePhotos, { target: document.getElementById('app')! });
