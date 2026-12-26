
import { Suspense, useMemo, useRef, useState, useEffect } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import {
  OrbitControls,
  Stars,
  Line,
  Float,
  Html,
  useTexture,
} from '@react-three/drei';
import * as THREE from 'three';

const EARTH_TEXTURE =
  'https://threejs.org/examples/textures/planets/earth_atmos_2048.jpg';

function getRiskColor(level) {
  const risk = String(level || '').toUpperCase();

  if (risk === 'CRITICAL') return '#ff3157';
  if (risk === 'HIGH') return '#ff914d';
  if (risk === 'MEDIUM') return '#f2d16b';
  if (risk === 'LOW') return '#a9f47c';

  return '#5bd6ff';
}

function isSuspicious(edge) {
  return /suspicious|flagged|malicious|unauthorized|anomalous/i.test(
    edge?.type || edge?.relationship || ''
  );
}

function getNodePosition(index, total) {
  const angle = (index / Math.max(total, 1)) * Math.PI * 2;
  const ring = index % 2 === 0 ? 1.65 : 2.05;
  const height = Math.sin(index * 2.1) * 1.15;

  return [
    Math.cos(angle) * ring,
    height,
    Math.sin(angle) * ring,
  ];
}

// EARTH: continues rotating at its original speed.
function EarthBackground() {
  const group = useRef();
  const texture = useTexture(EARTH_TEXTURE);

  texture.colorSpace = THREE.SRGBColorSpace;

  useFrame((state, delta) => {
    if (group.current) {
      group.current.rotation.y += delta * 0.035;
    }
  });

  return (
    <group ref={group} position={[0, 0, -1.3]}>
      <mesh>
        <sphereGeometry args={[2.65, 64, 64]} />
        <meshBasicMaterial
          map={texture}
          color="#8ab7a2"
          transparent
          opacity={0.19}
          depthWrite={false}
        />
      </mesh>

      <mesh scale={1.015}>
        <sphereGeometry args={[2.65, 48, 48]} />
        <meshBasicMaterial
          color="#42f5a1"
          wireframe
          transparent
          opacity={0.045}
          depthWrite={false}
        />
      </mesh>

      <mesh scale={1.08}>
        <sphereGeometry args={[2.65, 48, 48]} />
        <meshBasicMaterial
          color="#32f59b"
          transparent
          opacity={0.055}
          side={THREE.BackSide}
          blending={THREE.AdditiveBlending}
          depthWrite={false}
        />
      </mesh>
    </group>
  );
}

function ThreatNode({
  node,
  position,
  risk,
  selected,
  dimmed,
  onClick,
}) {
  const color = getRiskColor(risk);
  const pulse = useRef();

  useFrame((state) => {
    if (pulse.current) {
      const scale =
        1 + Math.sin(state.clock.elapsedTime * 2.2) * 0.12;

      pulse.current.scale.setScalar(scale);
    }
  });

  return (
    <Float speed={1.2} rotationIntensity={0.12} floatIntensity={0.16}>
      <group position={position}>
        <mesh
          onClick={(event) => {
            event.stopPropagation();
            onClick();
          }}
        >
          <sphereGeometry args={[selected ? 0.19 : 0.12, 24, 24]} />

          <meshStandardMaterial
            color={color}
            emissive={color}
            emissiveIntensity={selected ? 4 : dimmed ? 0.35 : 2.2}
            roughness={0.2}
            metalness={0.35}
            transparent
            opacity={dimmed ? 0.28 : 1}
            depthWrite={!dimmed}
          />
        </mesh>

        <mesh ref={pulse}>
          <sphereGeometry args={[0.21, 20, 20]} />

          <meshBasicMaterial
            color={color}
            transparent
            opacity={selected ? 0.4 : dimmed ? 0.035 : 0.18}
            depthWrite={false}
          />
        </mesh>

        {selected && (
          <>
            <mesh>
              <sphereGeometry args={[0.34, 24, 24]} />

              <meshBasicMaterial
                color={color}
                wireframe
                transparent
                opacity={0.85}
              />
            </mesh>

            <mesh>
              <sphereGeometry args={[0.43, 24, 24]} />

              <meshBasicMaterial
                color={color}
                wireframe
                transparent
                opacity={0.2}
              />
            </mesh>
          </>
        )}

        <Html
          position={[0.2, 0.23, 0]}
          center={false}
          distanceFactor={9}
          style={{ pointerEvents: 'none' }}
        >
          <div
            style={{
              background: selected
                ? 'rgba(5, 12, 17, 0.98)'
                : 'rgba(5, 12, 17, 0.85)',
              border: `1px solid ${color}${dimmed ? '30' : '88'}`,
              borderRadius: '4px',
              padding: '5px 8px',
              whiteSpace: 'nowrap',
              color: '#f2f7f5',
              fontFamily: 'monospace',
              fontSize: '10px',
              letterSpacing: '1px',
              opacity: dimmed ? 0.3 : 1,
              boxShadow: selected ? `0 0 18px ${color}60` : 'none',
              transition: 'opacity 0.2s ease',
            }}
          >
            <div style={{ color, fontWeight: 800 }}>
              {node.id}
            </div>

            <div
              style={{
                color: '#a6b8b3',
                fontSize: '8px',
                marginTop: '3px',
              }}
            >
              {String(risk || 'UNKNOWN').toUpperCase()}
            </div>
          </div>
        </Html>
      </group>
    </Float>
  );
}

function NetworkScene({
  nodes,
  edges,
  riskMap,
  selectedNode,
  selectedRelationship,
  onSelect,
}) {
  const positions = useMemo(() => {
    const map = {};

    nodes.forEach((node, index) => {
      map[node.id] = getNodePosition(index, nodes.length);
    });

    return map;
  }, [nodes]);

  const connectedNodeIds = useMemo(() => {
    const connected = new Set();

    if (!selectedNode) return connected;

    edges.forEach((edge) => {
      if (edge.source === selectedNode) {
        connected.add(edge.target);
      }

      if (edge.target === selectedNode) {
        connected.add(edge.source);
      }
    });

    return connected;
  }, [edges, selectedNode]);

  const arcs = useMemo(() => {
    return edges
      .map((edge, index) => {
        const start = positions[edge.source];
        const end = positions[edge.target];

        if (!start || !end) return null;

        const suspicious = isSuspicious(edge);

        const a = new THREE.Vector3(...start);
        const b = new THREE.Vector3(...end);

        const middle = a.clone().add(b).multiplyScalar(0.5);
        middle.z += 0.65;

        const points = new THREE.QuadraticBezierCurve3(
          a,
          middle,
          b
        )
          .getPoints(40)
          .map((point) => point.toArray());

        const isSelected = Boolean(
          selectedRelationship &&
          (
            (
              edge.source === selectedRelationship.source &&
              edge.target === selectedRelationship.target
            ) ||
            (
              edge.source === selectedRelationship.target &&
              edge.target === selectedRelationship.source
            )
          )
        );

        const isConnected = Boolean(
          selectedNode &&
          (
            edge.source === selectedNode ||
            edge.target === selectedNode
          )
        );

        return {
          id: `${edge.source}-${edge.target}-${index}`,
          points,
          suspicious,
          isSelected,
          isConnected,
        };
      })
      .filter(Boolean);
  }, [edges, positions, selectedRelationship, selectedNode]);

  return (
    <>
      <ambientLight intensity={0.65} />

      <pointLight
        position={[4, 5, 5]}
        intensity={2.5}
        color="#c5ffe0"
      />

      <pointLight
        position={[-5, -3, 4]}
        intensity={2}
        color="#28b9ff"
      />

      {/* STARS: independently animated background */}
      <Stars
        radius={80}
        depth={60}
        count={2500}
        factor={3}
        saturation={0.15}
        fade
        speed={0.8}
      />

      <EarthBackground />

      {arcs.map((arc) => (
        <Line
          key={arc.id}
          points={arc.points}
          color={
            arc.isSelected
              ? '#ffffff'
              : arc.isConnected
                ? arc.suspicious
                  ? '#ff3157'
                  : '#50e99b'
                : arc.suspicious
                  ? '#ff3157'
                  : '#50e99b'
          }
          lineWidth={
            arc.isSelected
              ? 5
              : arc.isConnected
                ? 3
                : 1.3
          }
          transparent
          opacity={
            arc.isSelected
              ? 1
              : selectedNode
                ? arc.isConnected
                  ? 0.95
                  : 0.1
                : arc.suspicious
                  ? 0.95
                  : 0.55
          }
        />
      ))}

      {nodes.map((node) => {
        const selected = selectedNode === node.id;

        const dimmed = Boolean(
          selectedNode &&
          !selected &&
          !connectedNodeIds.has(node.id)
        );

        return (
          <ThreatNode
            key={node.id}
            node={node}
            position={positions[node.id]}
            risk={riskMap[node.id] || node.risk_level}
            selected={selected}
            dimmed={dimmed}
            onClick={() => onSelect(node.id)}
          />
        );
      })}
    </>
  );
}

function InvestigationPanel({
  node,
  edges,
  risk,
  riskDetails,
  selectedRelationship,
  onClose,
  onSelectEntity,
}) {
  const connections = edges.filter(
    (edge) =>
      edge.source === node.id ||
      edge.target === node.id
  );

  const suspicious = connections.filter(isSuspicious);

  const selectedEdge = selectedRelationship
    ? edges.find(
        (edge) =>
          (
            edge.source === selectedRelationship.source &&
            edge.target === selectedRelationship.target
          ) ||
          (
            edge.source === selectedRelationship.target &&
            edge.target === selectedRelationship.source
          )
      )
    : null;

  const relationshipType =
    selectedEdge?.type ||
    selectedEdge?.relationship ||
    selectedRelationship?.relationship ||
    'CONNECTED';

  const relationshipIsSuspicious =
    selectedEdge
      ? isSuspicious(selectedEdge)
      : isSuspicious({
          relationship: relationshipType,
        });

  const score = riskDetails?.risk_score ?? riskDetails?.score;

  const source = selectedRelationship?.source || node.id;
  const target = selectedRelationship?.target || 'NOT SPECIFIED';

  return (
    <div className="earth-investigation-panel">
      <div className="earth-panel-heading">
        <span>ENTITY INVESTIGATION</span>
        <button onClick={onClose}>×</button>
      </div>

      <div className="earth-entity-id">{node.id}</div>

      <div className="earth-entity-type">
        ENTITY TYPE / {node.type || 'UNKNOWN'}
      </div>

      <div
        className="earth-risk-box"
        style={{
          borderColor: `${getRiskColor(risk)}66`,
        }}
      >
        <div className="earth-small-label">
          CURRENT RISK CLASSIFICATION
        </div>

        <div
          className="earth-risk-value"
          style={{
            color: getRiskColor(risk),
          }}
        >
          {risk}
        </div>

        <div className="earth-small-label">
          {score !== undefined && score !== null
            ? `RISK SCORE / ${score}`
            : 'RISK SCORE / NOT SUPPLIED'}
        </div>
      </div>

      {selectedRelationship && (
        <>
          <div className="earth-small-label earth-section-label">
            SELECTED RELATIONSHIP
          </div>

          <div className="earth-linked-entity">
            <strong>{source} → {target}</strong>
            <span>{String(relationshipType).toUpperCase()}</span>
          </div>

          <div className="earth-investigation-notes">
            <strong>WHY WAS THIS FLAGGED?</strong>

            <p>
              {relationshipIsSuspicious
                ? `The connection between ${source} and ${target} is labelled "${relationshipType}". The current prototype treats this relationship as suspicious and recommends manual review.`
                : `The connection between ${source} and ${target} is recorded as "${relationshipType}". No suspicious label is recorded for this relationship.`}
            </p>
          </div>

          <div className="earth-investigation-notes">
            <strong>RECOMMENDED ANALYST ACTION</strong>

            <p>
              Verify the origin of this connection, review relevant
              access and activity logs, and check whether the
              relationship is expected and authorized.
            </p>
          </div>
        </>
      )}

      <div className="earth-small-label earth-section-label">
        CONNECTION ANALYSIS
      </div>

      <div className="earth-stat-grid">
        <div>
          <strong>{connections.length}</strong>
          <span>TOTAL LINKS</span>
        </div>

        <div>
          <strong className="earth-red">
            {suspicious.length}
          </strong>
          <span>FLAGGED LINKS</span>
        </div>
      </div>

      <div className="earth-small-label earth-section-label">
        LINKED ENTITIES
      </div>

      {connections.length > 0 ? (
        connections.map((edge, index) => {
          const linkedEntityId =
            edge.source === node.id
              ? edge.target
              : edge.source;

          const linkedEntityType =
            edge.source === node.id
              ? 'OUTGOING'
              : 'INCOMING';

          return (
            <button
              className="earth-linked-entity earth-linked-entity-button"
              key={`${linkedEntityId}-${index}`}
              onClick={() => onSelectEntity(linkedEntityId)}
              type="button"
            >
              <strong>{linkedEntityId}</strong>

              <span>
                {linkedEntityType} /{' '}
                {edge.type || edge.relationship || 'CONNECTED'}
              </span>
            </button>
          );
        })
      ) : (
        <div className="earth-investigation-notes">
          <p>No connected entities were found in the current graph.</p>
        </div>
      )}

      <div className="earth-investigation-notes">
        <strong>INVESTIGATION SUMMARY</strong>

        <p>
          {suspicious.length
            ? `${suspicious.length} suspicious or flagged relationship(s) are recorded for this entity. Further investigation is recommended.`
            : 'No suspicious relationship is recorded for this entity in the current graph.'}
        </p>
      </div>

      <div className="earth-small-label" style={{ marginTop: 12 }}>
        SYNTHETIC TEST DATA — PROTOTYPE ANALYSIS
      </div>
    </div>
  );
}

export default function ThreatNetwork3D({
  nodes: suppliedNodes,
  edges: suppliedEdges,
  riskResults,
  selectedEntityId,
  selectedRelationship,
  onEntitySelect,
}) {
  const [localSelectedNode, setLocalSelectedNode] = useState(null);
  const [dismissedExternalSelection, setDismissedExternalSelection] =
    useState(false);

  const nodes = suppliedNodes || [];
  const edges = suppliedEdges || [];

  const selectedNode =
    localSelectedNode ||
    (dismissedExternalSelection ? null : selectedEntityId);

  useEffect(() => {
    setLocalSelectedNode(null);
    setDismissedExternalSelection(false);
  }, [selectedEntityId]);

  const riskDetailsMap = useMemo(() => {
    const map = {};

    const results = Array.isArray(riskResults)
      ? riskResults
      : riskResults?.results || [];

    results.forEach((item) => {
      if (item.id) {
        map[item.id] = item;
      }
    });

    return map;
  }, [riskResults]);

  const riskMap = useMemo(() => {
    const map = {};

    Object.entries(riskDetailsMap).forEach(([id, item]) => {
      map[id] =
        item.risk_level ||
        item.risk ||
        item.severity ||
        'UNKNOWN';
    });

    return map;
  }, [riskDetailsMap]);

  const selectedEntity = nodes.find(
    (node) => node.id === selectedNode
  );

  const selectEntity = (id) => {
    setDismissedExternalSelection(true);
    setLocalSelectedNode(id);

    if (onEntitySelect) {
      onEntitySelect(id);
    }
  };

  const closeInvestigation = () => {
    setLocalSelectedNode(null);
    setDismissedExternalSelection(true);

    if (onEntitySelect) {
      onEntitySelect(null);
    }
  };

  return (
    <div className="earth-network-shell">
      <div className="earth-network-header">
        <div>
          <span className="earth-network-kicker">
            PHANTOM//TRACE / PLANETARY INTELLIGENCE
          </span>

          <strong>GLOBAL THREAT MONITOR</strong>
        </div>

        <div className="earth-network-status">
          <span className="earth-status-pulse" />
          NETWORK ACTIVE
        </div>
      </div>

      <div className="earth-canvas">
        <Canvas
          camera={{
            position: [0, 0.7, 8.5],
            fov: 43,
          }}
          dpr={[1, 1.5]}
          gl={{
            antialias: true,
            alpha: true,
          }}
          onPointerMissed={() => {
            setLocalSelectedNode(null);
            setDismissedExternalSelection(true);

            if (onEntitySelect) {
              onEntitySelect(null);
            }
          }}
        >
          <Suspense fallback={null}>
            <NetworkScene
              nodes={nodes}
              edges={edges}
              riskMap={riskMap}
              selectedNode={selectedNode}
              selectedRelationship={selectedRelationship}
              onSelect={selectEntity}
            />
          </Suspense>

          <OrbitControls
            enablePan={false}
            enableZoom={false}
            enableRotate
            autoRotate={false}
            enableDamping
            dampingFactor={0.06}
          />
        </Canvas>

        {selectedEntity && (
          <InvestigationPanel
            node={selectedEntity}
            edges={edges}
            risk={
              riskMap[selectedNode] ||
              selectedEntity.risk_level ||
              'UNKNOWN'
            }
            riskDetails={riskDetailsMap[selectedNode]}
            selectedRelationship={selectedRelationship}
            onClose={closeInvestigation}
            onSelectEntity={selectEntity}
          />
        )}

        <div className="earth-canvas-instruction">
          <span className="earth-instruction-dot" />
          SELECT A NODE TO INVESTIGATE
        </div>

        <div className="earth-coordinate-label">
          LIVE NETWORK / 3D ENTITY MODEL
        </div>
      </div>

      <div className="earth-network-footer">
        <div className="earth-legend">
          {[
            ['#ff3157', 'CRITICAL'],
            ['#ff914d', 'HIGH'],
            ['#f2d16b', 'MEDIUM'],
            ['#a9f47c', 'LOW'],
            ['#5bd6ff', 'UNKNOWN'],
          ].map(([color, label]) => (
            <span key={label}>
              <i style={{ background: color }} />
              {label}
            </span>
          ))}
        </div>

        <span className="earth-footer-note">
          {nodes.length} ENTITIES / {edges.length} CONNECTIONS
        </span>
      </div>
    </div>
  );
}
