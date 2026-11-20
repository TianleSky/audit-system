"""Fixed Cypher query templates — do not let LLM rewrite these."""

GET_CONTROLLER_METHODS = """
MATCH (c:Class)-[:CodeRelation {type: 'HAS_METHOD'}]->(m:Method)
WHERE
    (c.content CONTAINS '@RestController' OR c.content CONTAINS '@Controller')
    AND NOT m.filePath CONTAINS 'Feign'
    AND NOT m.filePath CONTAINS '/client/'
    AND (
        m.content CONTAINS 'GetMapping'
        OR m.content CONTAINS 'PostMapping'
        OR m.content CONTAINS 'PutMapping'
        OR m.content CONTAINS 'DeleteMapping'
        OR m.content CONTAINS 'PatchMapping'
        OR m.content CONTAINS 'RequestMapping'
    )
RETURN
  m.id AS uid,
  c.name AS controller,
  m.name AS function,
  m.startLine AS start_line,
  m.endLine AS end_line,
  m.filePath AS file_path,
  m.parameterCount AS param_count
ORDER BY controller, start_line
"""

GET_INHERITED_CONTROLLER_METHODS = """
MATCH (c:Class)-[:CodeRelation {type: 'IMPLEMENTS'}]->(i:Interface)
MATCH (i)-[:CodeRelation {type: 'HAS_METHOD'}]->(im:Method)
MATCH (c)-[:CodeRelation {type: 'HAS_METHOD'}]->(m:Method)
WHERE
    (c.content CONTAINS '@RestController' OR c.content CONTAINS '@Controller')
    AND NOT m.filePath CONTAINS 'Feign'
    AND NOT m.filePath CONTAINS '/client/'
    AND m.name = im.name
    AND m.parameterCount = im.parameterCount
    AND NOT (
        m.content CONTAINS 'GetMapping'
        OR m.content CONTAINS 'PostMapping'
        OR m.content CONTAINS 'PutMapping'
        OR m.content CONTAINS 'DeleteMapping'
        OR m.content CONTAINS 'PatchMapping'
        OR m.content CONTAINS 'RequestMapping'
    )
    AND (
        im.content CONTAINS 'GetMapping'
        OR im.content CONTAINS 'PostMapping'
        OR im.content CONTAINS 'PutMapping'
        OR im.content CONTAINS 'DeleteMapping'
        OR im.content CONTAINS 'PatchMapping'
        OR im.content CONTAINS 'RequestMapping'
    )
RETURN DISTINCT
  m.id AS uid,
  c.name AS controller,
  m.name AS function,
  m.startLine AS start_line,
  m.endLine AS end_line,
  m.filePath AS file_path,
  m.parameterCount AS param_count,
  im.startLine AS mapping_start_line,
  im.endLine AS mapping_end_line,
  im.filePath AS mapping_file_path,
  i.name AS mapping_owner
ORDER BY controller, start_line
"""

GET_METHOD_CALLS = """
MATCH (c:Class {name: '%(controller)s'})-[:CodeRelation {type: 'HAS_METHOD'}]->(m:Method {name: '%(function)s'})
      -[:CodeRelation {type: 'CALLS'}]->(target)
RETURN target.name AS name, labels(target)[0] AS kind, target.filePath AS file_path
"""

# Laravel handlers: routes file -CALLS(laravel-route)-> controller Method
# Do NOT filter on routesFile.content — GitNexus File.content is often incomplete/stale.
GET_PHP_HANDLERS = """
MATCH (routesFile:File)-[:CodeRelation {type: 'CALLS', reason: 'laravel-route'}]->(m:Method)
MATCH (c:Class)-[:CodeRelation {type: 'HAS_METHOD'}]->(m)
WHERE routesFile.filePath CONTAINS 'routes/'
  AND m.filePath CONTAINS 'Controller'
RETURN DISTINCT
  routesFile.filePath AS route_file,
  c.name AS controller,
  m.name AS function,
  m.filePath AS file_path,
  m.startLine AS start_line,
  m.endLine AS end_line,
  m.parameterCount AS param_count
ORDER BY route_file, controller, start_line
"""

# Laravel Route nodes (full URL path incl. group prefix + middleware)
GET_PHP_ROUTE_PATHS = """
MATCH (route:Route)
MATCH (routesFile:File)-[:CodeRelation {type: 'HANDLES_ROUTE'}]->(route)
RETURN
  route.name AS path,
  route.middleware AS middleware,
  routesFile.filePath AS route_file
ORDER BY route.name
"""

GET_PHP_METHOD_CALLS = """
MATCH (c:Class {name: '%(controller)s'})-[:CodeRelation {type: 'HAS_METHOD'}]->(m:Method {name: '%(function)s'})
      -[:CodeRelation {type: 'CALLS'}]->(target)
RETURN target.name AS name, labels(target)[0] AS kind, target.filePath AS file_path
"""