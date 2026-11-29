'use strict';

// Conditions use the same comma-separated values and inclusive port ranges as rules.rs.
function ruleCondition(rule) {
  const values = rule.value.split(',').map(value => value.trim()).filter(Boolean);
  if (!values.length) return { error: 'empty' };
  if (!rule.enabled) return {};
  if (rule.kind === 'port') {
    const ranges = values.map(value => {
      const match = /^(\+?\d+)(?:\s*-\s*(\+?\d+))?$/.exec(value);
      if (!match) return null;
      const first = Number(match[1]);
      const last = Number(match[2] ?? match[1]);
      return first <= last && last <= 65535 ? { first, last } : null;
    });
    return ranges.includes(null) ? { error: 'port' } : { ranges };
  }
  if (rule.kind === 'ip_cidr') {
    const prefixes = values.map(rulePrefix);
    return prefixes.includes(null) ? { error: 'ip' } : { prefixes };
  }
  const names = values.map(value => {
    // The runtime folds ASCII case for these matching modes.
    if (['domain', 'domain_suffix', 'domain_keyword', 'process_name'].includes(rule.kind)) {
      value = value.replace(/[A-Z]/g, letter => letter.toLowerCase());
    }
    return rule.kind === 'domain_suffix' ? value.replace(/^\.+/, '') : value;
  });
  return { names };
}

function rulePrefix(value) {
  const parts = value.split('/').map(part => part.trim());
  if (parts.length > 2) return null;
  const [address, length] = parts;
  const bits = address.includes(':') ? 128 : 32;
  if (length !== undefined && !/^\+?\d+$/.test(length)) return null;
  const prefix = length === undefined ? bits : Number(length);
  if (prefix > bits) return null;

  let number;
  if (bits === 32) {
    const octets = address.split('.');
    if (octets.length !== 4 || !octets.every(part => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)) return null;
    number = octets.reduce((acc, part) => (acc << 8n) | BigInt(part), 0n);
  } else {
    if (!/^[0-9a-f:.]+$/i.test(address)) return null;
    let expanded;
    try {
      expanded = new URL(`http://[${address}]`).hostname.slice(1, -1);
    } catch {
      return null;
    }
    const halves = expanded.split('::').map(half => half ? half.split(':') : []);
    const groups = halves.length === 1 ? halves[0]
      : [...halves[0], ...Array(8 - halves[0].length - halves[1].length).fill('0'), ...halves[1]];
    number = groups.reduce((acc, part) => (acc << 16n) | BigInt('0x' + part), 0n);
  }
  return { bits, prefix, network: number >> BigInt(bits - prefix) };
}

function validateRuleDraft(rules) {
  const exact = new Map();
  const namesByKind = new Map();
  const ports = [];
  const networks = new Map();

  return rules.map((rule, index) => {
    const condition = ruleCondition(rule);
    if (condition.error) return { error: condition.error };
    if (!rule.enabled) return {};
    const { ranges, prefixes, names } = condition;
    const tokens = ranges?.map(({ first, last }) => `${first}-${last}`)
      ?? prefixes?.map(({ bits, prefix, network }) => `${bits}/${prefix}/${network}`) ?? names;
    const signature = JSON.stringify([rule.kind, rule.target, [...new Set(tokens)].sort()]);
    const duplicate = exact.get(signature);
    if (duplicate !== undefined) return { warning: 'duplicate', earlier: duplicate + 1 };

    const known = namesByKind.get(rule.kind) ?? new Map();
    const isDomain = rule.kind === 'domain' || rule.kind === 'domain_suffix';
    let owners;
    if (ranges) {
      owners = ranges.map(({ first, last }) =>
        ports.find(range => range.first <= first && range.last >= last)?.index);
    } else if (prefixes) {
      owners = prefixes.map(({ bits, prefix, network }) => {
        for (const [length, entries] of networks.get(bits) ?? []) {
          if (length > prefix) continue;
          const owner = entries.get(network >> BigInt(prefix - length));
          if (owner !== undefined) return owner;
        }
      });
    } else {
      const earlierSuffixes = isDomain ? namesByKind.get('domain_suffix') : undefined;
      owners = names.map(name => {
        if (known.has(name)) return known.get(name);
        if (!earlierSuffixes) return;
        for (let label = name; label; ) {
          if (earlierSuffixes.has(label)) return earlierSuffixes.get(label);
          const dot = label.indexOf('.');
          label = dot < 0 ? '' : label.slice(dot + 1);
        }
      });
    }

    exact.set(signature, index);
    if (owners.every(owner => owner !== undefined)) {
      return { warning: 'shadowed', earlier: owners.every(owner => owner === owners[0]) ? owners[0] + 1 : null };
    }

    if (ranges) {
      ranges.forEach((range, pos) => { if (owners[pos] === undefined) ports.push({ ...range, index }); });
    } else if (prefixes) {
      prefixes.forEach(({ bits, prefix, network }, pos) => {
        if (owners[pos] !== undefined) return;
        if (!networks.has(bits)) networks.set(bits, new Map());
        const lengths = networks.get(bits);
        if (!lengths.has(prefix)) lengths.set(prefix, new Map());
        lengths.get(prefix).set(network, index);
      });
    } else {
      names.forEach((name, pos) => { if (owners[pos] === undefined) known.set(name, index); });
      namesByKind.set(rule.kind, known);
    }
    return {};
  });
}
