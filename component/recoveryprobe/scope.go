package recoveryprobe

import (
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	C "github.com/metacubex/mihomo/constant"
)

type routeKey struct{ group, node string }
type scopeSnapshot struct {
	objects  map[string]C.Proxy
	routes   map[routeKey]C.Proxy
	eligible map[string]C.Proxy
}

// snapshot reads membership only. Shared Selector.Now/Set do not provide
// synchronized selection access; manual-choice cancellation belongs to the client.
func (e *Engine) snapshot(request Request) (*scopeSnapshot, error) {
	s := &scopeSnapshot{
		objects:  make(map[string]C.Proxy),
		routes:   make(map[routeKey]C.Proxy),
		eligible: make(map[string]C.Proxy),
	}
	root, ok := e.lookup(request.Root)
	if !ok {
		return nil, errScope
	}
	rootSelector, ok := root.Adapter().(*outboundgroup.Selector)
	if !ok {
		return nil, errScope
	}
	s.objects[request.Root] = root
	groups := map[string]*outboundgroup.Selector{request.Root: rootSelector}
	for _, member := range rootSelector.Proxies() {
		if child, isSelector := member.Adapter().(*outboundgroup.Selector); isSelector {
			if member.Name() == request.Root {
				return nil, errScope
			}
			groups[member.Name()] = child
		} else if _, isGroup := member.Adapter().(outboundgroup.ProxyGroup); isGroup {
			if member.Name() == request.Root {
				return nil, errScope
			}
			if _, exists := s.objects[member.Name()]; !exists && len(s.objects) >= maxScope {
				return nil, errScope
			}
			if previous, exists := s.objects[member.Name()]; exists && previous != member {
				return nil, errScope
			}
			s.objects[member.Name()] = member
			continue
		}
	}
	if _, ok := groups[request.Current.Group]; !ok {
		return nil, errScope
	}
	for groupName, selector := range groups {
		groupProxy, exists := e.lookup(groupName)
		if !exists || groupProxy.Adapter() != selector {
			return nil, errScope
		}
		if previous, exists := s.objects[groupName]; exists && previous != groupProxy {
			return nil, errScope
		}
		s.objects[groupName] = groupProxy
		for _, member := range selector.Proxies() {
			if _, exists := s.objects[member.Name()]; !exists && len(s.objects) >= maxScope {
				return nil, errScope
			}
			// Provider leaves live in selector membership, not tunnel's global map.
			// Capture exact objects and reject ambiguous names across the scope.
			if previous, exists := s.objects[member.Name()]; exists && previous != member {
				return nil, errScope
			}
			s.objects[member.Name()] = member
			if _, isGroup := member.Adapter().(outboundgroup.ProxyGroup); isGroup {
				if groupName != request.Root {
					return nil, errScope
				}
				continue
			}
			s.routes[routeKey{groupName, member.Name()}] = member
			if protocol(member) != "" {
				s.eligible[member.Name()] = member
			}
		}
	}
	if len(s.eligible) == 0 && len(request.Candidates) == 0 {
		return s, nil
	}
	if s.routes[routeKey{request.Current.Group, request.Current.Selection}] == nil {
		return nil, errScope
	}
	for _, candidate := range request.Candidates {
		if s.routes[routeKey{candidate.Group, candidate.Node}] == nil {
			return nil, errScope
		}
		if candidate.Group == request.Root || candidate.Group == request.Current.Group {
			if candidate.OuterGroup != nil {
				return nil, errScope
			}
		} else if candidate.OuterGroup == nil || *candidate.OuterGroup != request.Root {
			return nil, errScope
		}
	}
	return s, nil
}

func (e *Engine) current(request Request, before *scopeSnapshot) bool {
	if !e.ready() {
		return false
	}
	after, err := e.snapshot(request)
	if err != nil || len(before.objects) != len(after.objects) || len(before.routes) != len(after.routes) ||
		len(before.eligible) != len(after.eligible) {
		return false
	}
	for name, proxy := range before.objects {
		if after.objects[name] != proxy {
			return false
		}
	}
	for key, proxy := range before.routes {
		if after.routes[key] != proxy {
			return false
		}
	}
	return true
}
