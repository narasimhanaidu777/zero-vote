import { useEffect, useState } from 'react';
import { Layout } from './components/Layout';
import { Home } from './components/Home';
import { CreateElection } from './components/CreateElection';
import { ElectionDetail } from './components/ElectionDetail';

type Route =
  | { name: 'home' }
  | { name: 'create' }
  | { name: 'election'; id: string };

function parseHash(): Route {
  const h = window.location.hash.replace(/^#\/?/, '');
  if (h.startsWith('election/')) {
    const id = h.slice('election/'.length);
    if (id) return { name: 'election', id };
  }
  if (h === 'create') return { name: 'create' };
  return { name: 'home' };
}

function setHash(route: Route) {
  if (route.name === 'home') window.location.hash = '/';
  else if (route.name === 'create') window.location.hash = '/create';
  else window.location.hash = `/election/${route.id}`;
}

export default function App() {
  const [route, setRoute] = useState<Route>(parseHash());

  useEffect(() => {
    const onHash = () => setRoute(parseHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  function navigate(route: Route) {
    setHash(route);
    setRoute(route);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  return (
    <Layout onNavigateHome={() => navigate({ name: 'home' })}>
      {route.name === 'home' && (
        <Home
          onOpenElection={(id) => navigate({ name: 'election', id })}
          onOpenCreate={() => navigate({ name: 'create' })}
        />
      )}
      {route.name === 'create' && (
        <CreateElection
          onCancel={() => navigate({ name: 'home' })}
          onCreated={(id) => navigate({ name: 'election', id })}
        />
      )}
      {route.name === 'election' && (
        <ElectionDetail
          electionId={route.id}
          onBack={() => navigate({ name: 'home' })}
        />
      )}
    </Layout>
  );
}
